"""
EduShield AI - Lambda de Análisis WAF
======================================
Consulta logs reales de AWS WAF desde CloudWatch Logs Insights,
identifica actividad web bloqueada y genera un informe SOC
mediante Amazon Bedrock (Nova Lite).
"""

import json
import os
import time
import boto3
from datetime import datetime, timedelta, timezone

# Clientes AWS
logs_client = boto3.client('logs')
bedrock = boto3.client('bedrock-runtime')

# Configuracion desde variables de entorno
WAF_LOG_GROUPS = os.environ.get(
    'WAF_LOG_GROUPS',
    'aws-waf-logs-portal-corporativo,aws-waf-logs-dai-api-prod,aws-waf-logs-intranet'
).split(',')

WAF_LOOKBACK_MINUTES = int(os.environ.get('WAF_LOOKBACK_MINUTES', '15'))

BEDROCK_MODEL_ID = 'amazon.nova-lite-v1:0'


def lambda_handler(event, context):
    """Handler principal de la Lambda."""
    try:
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(minutes=WAF_LOOKBACK_MINUTES)

        start_epoch = int(start_time.timestamp())
        end_epoch = int(end_time.timestamp())

        # Ejecutar consultas de WAF logs
        blocked_events = query_blocked_events(start_epoch, end_epoch)
        top_ips = query_top_blocked_ips(start_epoch, end_epoch)
        top_countries = query_top_countries(start_epoch, end_epoch)
        top_uris = query_top_uris(start_epoch, end_epoch)
        top_rules = query_top_rules(start_epoch, end_epoch)

        # Construir contexto
        waf_context = build_waf_context(
            blocked_events, top_ips, top_countries, top_uris, top_rules,
            start_time, end_time
        )

        # Generar informe con Bedrock
        report = generate_waf_report(waf_context)

        return {
            'statusCode': 200,
            'headers': {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*',
                'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
                'Access-Control-Allow-Headers': '*'
            },
            'body': json.dumps({
                'report': report,
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'window_minutes': WAF_LOOKBACK_MINUTES,
                'log_groups': WAF_LOG_GROUPS
            })
        }

    except Exception as e:
        return {
            'statusCode': 500,
            'headers': {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*'
            },
            'body': json.dumps({'error': str(e)})
        }


def run_insights_query(query, start_epoch, end_epoch):
    """Ejecuta una consulta en CloudWatch Logs Insights y espera el resultado."""
    try:
        response = logs_client.start_query(
            logGroupNames=WAF_LOG_GROUPS,
            startTime=start_epoch,
            endTime=end_epoch,
            queryString=query,
            limit=50
        )

        query_id = response['queryId']

        # Esperar resultado (max 30 segundos)
        for _ in range(30):
            result = logs_client.get_query_results(queryId=query_id)
            if result['status'] in ('Complete', 'Failed', 'Cancelled'):
                break
            time.sleep(1)

        if result['status'] == 'Complete':
            return result.get('results', [])
        else:
            return [{'status': result['status']}]

    except Exception as e:
        return [{'error': str(e)}]


def query_blocked_events(start_epoch, end_epoch):
    """Consulta eventos bloqueados recientes."""
    query = """
fields @timestamp, httpRequest.clientIp, httpRequest.country, httpRequest.uri,
       terminatingRuleId, action
| filter action = "BLOCK"
| sort @timestamp desc
| limit 20
"""
    return run_insights_query(query, start_epoch, end_epoch)


def query_top_blocked_ips(start_epoch, end_epoch):
    """Consulta top IPs bloqueadas."""
    query = """
fields httpRequest.clientIp
| filter action = "BLOCK"
| stats count(*) as total by httpRequest.clientIp
| sort total desc
| limit 10
"""
    return run_insights_query(query, start_epoch, end_epoch)


def query_top_countries(start_epoch, end_epoch):
    """Consulta top paises de origen de trafico bloqueado."""
    query = """
fields httpRequest.country
| filter action = "BLOCK"
| stats count(*) as total by httpRequest.country
| sort total desc
| limit 10
"""
    return run_insights_query(query, start_epoch, end_epoch)


def query_top_uris(start_epoch, end_epoch):
    """Consulta top URIs atacadas."""
    query = """
fields httpRequest.uri
| filter action = "BLOCK"
| stats count(*) as total by httpRequest.uri
| sort total desc
| limit 10
"""
    return run_insights_query(query, start_epoch, end_epoch)


def query_top_rules(start_epoch, end_epoch):
    """Consulta reglas WAF mas activadas."""
    query = """
fields terminatingRuleId
| filter action = "BLOCK"
| stats count(*) as total by terminatingRuleId
| sort total desc
| limit 10
"""
    return run_insights_query(query, start_epoch, end_epoch)


def format_insights_results(results):
    """Formatea resultados de Logs Insights para el contexto."""
    if not results:
        return "Sin resultados"

    formatted = []
    for row in results:
        entry = {}
        for field in row:
            entry[field['field']] = field['value']
        formatted.append(entry)
    return json.dumps(formatted, indent=2, default=str)


def build_waf_context(blocked_events, top_ips, top_countries, top_uris, top_rules,
                      start_time, end_time):
    """Construye el contexto WAF para enviar a Bedrock."""
    context = f"""
=== DATOS DE AWS WAF - ACTIVIDAD WEB BLOQUEADA ===
Ventana de analisis: {start_time.strftime('%Y-%m-%d %H:%M')} a {end_time.strftime('%Y-%m-%d %H:%M')} UTC
Log groups consultados: {', '.join(WAF_LOG_GROUPS)}

--- EVENTOS BLOQUEADOS RECIENTES ---
{format_insights_results(blocked_events)}

--- TOP IPs BLOQUEADAS ---
{format_insights_results(top_ips)}

--- TOP PAISES DE ORIGEN ---
{format_insights_results(top_countries)}

--- TOP URIs ATACADAS ---
{format_insights_results(top_uris)}

--- REGLAS WAF MAS ACTIVADAS ---
{format_insights_results(top_rules)}
"""
    return context


def generate_waf_report(waf_context):
    """Genera un informe WAF SOC usando Amazon Bedrock."""
    prompt = f"""Eres un analista SOC senior especializado en seguridad web y AWS WAF.

Analiza los siguientes datos de logs WAF reales y genera un informe de actividad web bloqueada.

{waf_context}

Genera un informe con las siguientes secciones:

1. RESUMEN DE ACTIVIDAD WEB
   - Cantidad de eventos bloqueados.
   - Nivel de actividad: ALTO / MEDIO / BAJO.
   - Ventana de tiempo analizada.

2. ANALISIS DE IPs BLOQUEADAS
   - IPs con mas actividad.
   - Paises de origen predominantes.
   - Posible naturaleza del trafico (bot, scanner, ataque dirigido).

3. PATRONES DE ATAQUE DETECTADOS
   - URIs mas atacadas y su significado.
   - Tipos de reconocimiento web identificados.
   - Intentos contra rutas sensibles (/wp-login.php, /.env, /robots.txt, etc.)

4. REGLAS WAF ACTIVADAS
   - Reglas que mas bloquearon trafico.
   - Efectividad de la configuracion actual.
   - Posibles brechas o reglas faltantes.

5. EVALUACION DE RIESGO
   - Nivel de amenaza actual.
   - Probabilidad de ataque dirigido vs escaneo oportunista.

6. RECOMENDACIONES
   - Acciones inmediatas sugeridas.
   - IPs candidatas a bloqueo permanente.
   - Mejoras de configuracion WAF recomendadas.

7. PROXIMOS PASOS
   - Investigaciones adicionales necesarias.
   - Monitoreo sugerido.

Formato: Texto plano estructurado, orientado a equipos SOC.
Idioma: Espanol.
"""

    body = json.dumps({
        'messages': [
            {
                'role': 'user',
                'content': [{'text': prompt}]
            }
        ],
        'inferenceConfig': {
            'maxTokens': 4096,
            'temperature': 0.3
        }
    })

    response = bedrock.invoke_model(
        modelId=BEDROCK_MODEL_ID,
        contentType='application/json',
        accept='application/json',
        body=body
    )

    response_body = json.loads(response['body'].read())
    output_text = response_body['output']['message']['content'][0]['text']

    return output_text
