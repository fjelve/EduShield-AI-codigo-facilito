"""
EduShield AI - Lambda de Análisis General de Seguridad AWS
==========================================================
Consulta AWS Security Hub, GuardDuty, CloudTrail y WAF,
luego genera un informe SOC mediante Amazon Bedrock (Nova Lite).
"""

import json
import boto3
from datetime import datetime, timedelta, timezone

# Clientes AWS
securityhub = boto3.client('securityhub')
guardduty = boto3.client('guardduty')
cloudtrail = boto3.client('cloudtrail')
wafv2 = boto3.client('wafv2')
bedrock = boto3.client('bedrock-runtime')

# Configuracion
BEDROCK_MODEL_ID = 'amazon.nova-lite-v1:0'
LOOKBACK_HOURS = 24


def lambda_handler(event, context):
    """Handler principal de la Lambda."""
    try:
        # Recopilar datos de seguridad
        findings_securityhub = get_securityhub_findings()
        findings_guardduty = get_guardduty_findings()
        events_cloudtrail = get_cloudtrail_events()
        waf_info = get_waf_info()

        # Construir contexto para Bedrock
        security_context = build_security_context(
            findings_securityhub,
            findings_guardduty,
            events_cloudtrail,
            waf_info
        )

        # Generar informe SOC con Bedrock
        report = generate_soc_report(security_context)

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
                'sources': {
                    'securityhub_findings': len(findings_securityhub),
                    'guardduty_findings': len(findings_guardduty),
                    'cloudtrail_events': len(events_cloudtrail),
                    'waf_webacls': len(waf_info)
                }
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


def get_securityhub_findings():
    """Obtiene hallazgos activos de AWS Security Hub."""
    try:
        response = securityhub.get_findings(
            Filters={
                'RecordState': [{'Value': 'ACTIVE', 'Comparison': 'EQUALS'}],
                'WorkflowStatus': [{'Value': 'NEW', 'Comparison': 'EQUALS'}]
            },
            MaxResults=20,
            SortCriteria=[
                {'Field': 'SeverityNormalized', 'SortOrder': 'desc'}
            ]
        )
        findings = []
        for f in response.get('Findings', []):
            findings.append({
                'title': f.get('Title', 'Sin titulo'),
                'severity': f.get('Severity', {}).get('Label', 'UNKNOWN'),
                'description': f.get('Description', '')[:200],
                'resource_type': f.get('Resources', [{}])[0].get('Type', 'Unknown'),
                'resource_id': f.get('Resources', [{}])[0].get('Id', 'Unknown'),
                'created': f.get('CreatedAt', '')
            })
        return findings
    except Exception as e:
        return [{'error': str(e)}]


def get_guardduty_findings():
    """Obtiene findings de Amazon GuardDuty."""
    try:
        # Obtener detector ID
        detectors = guardduty.list_detectors()
        if not detectors.get('DetectorIds'):
            return [{'info': 'No hay detectores de GuardDuty activos'}]

        detector_id = detectors['DetectorIds'][0]

        # Obtener findings
        finding_ids_response = guardduty.list_findings(
            DetectorId=detector_id,
            FindingCriteria={
                'Criterion': {
                    'service.archived': {
                        'Eq': ['false']
                    }
                }
            },
            MaxResults=20,
            SortCriteria={
                'AttributeName': 'severity',
                'OrderBy': 'DESC'
            }
        )

        finding_ids = finding_ids_response.get('FindingIds', [])
        if not finding_ids:
            return [{'info': 'No hay findings activos en GuardDuty'}]

        # Obtener detalles
        details_response = guardduty.get_findings(
            DetectorId=detector_id,
            FindingIds=finding_ids[:10]
        )

        findings = []
        for f in details_response.get('Findings', []):
            findings.append({
                'type': f.get('Type', 'Unknown'),
                'severity': f.get('Severity', 0),
                'title': f.get('Title', 'Sin titulo'),
                'description': f.get('Description', '')[:200],
                'region': f.get('Region', ''),
                'created': f.get('CreatedAt', '')
            })
        return findings

    except Exception as e:
        return [{'error': str(e)}]


def get_cloudtrail_events():
    """Obtiene eventos recientes de AWS CloudTrail."""
    try:
        end_time = datetime.now(timezone.utc)
        start_time = end_time - timedelta(hours=LOOKBACK_HOURS)

        response = cloudtrail.lookup_events(
            StartTime=start_time,
            EndTime=end_time,
            MaxResults=20
        )

        events = []
        for event in response.get('Events', []):
            events.append({
                'event_name': event.get('EventName', ''),
                'event_source': event.get('EventSource', ''),
                'username': event.get('Username', ''),
                'event_time': event.get('EventTime', '').isoformat() if event.get('EventTime') else '',
                'resources': [r.get('ResourceName', '') for r in event.get('Resources', [])][:3]
            })
        return events

    except Exception as e:
        return [{'error': str(e)}]


def get_waf_info():
    """Obtiene informacion de WebACLs de AWS WAF."""
    try:
        # Listar WebACLs regionales
        regional_acls = wafv2.list_web_acls(Scope='REGIONAL')
        # Listar WebACLs de CloudFront
        try:
            cloudfront_acls = wafv2.list_web_acls(Scope='CLOUDFRONT')
        except Exception:
            cloudfront_acls = {'WebACLs': []}

        waf_data = []

        for acl in regional_acls.get('WebACLs', []):
            acl_detail = wafv2.get_web_acl(
                Name=acl['Name'],
                Scope='REGIONAL',
                Id=acl['Id']
            )
            rules = acl_detail.get('WebACL', {}).get('Rules', [])
            waf_data.append({
                'name': acl['Name'],
                'scope': 'REGIONAL',
                'rules_count': len(rules),
                'rules': [r.get('Name', '') for r in rules[:10]]
            })

        for acl in cloudfront_acls.get('WebACLs', []):
            waf_data.append({
                'name': acl['Name'],
                'scope': 'CLOUDFRONT',
                'rules_count': 0
            })

        return waf_data

    except Exception as e:
        return [{'error': str(e)}]


def build_security_context(securityhub_data, guardduty_data, cloudtrail_data, waf_data):
    """Construye el contexto de seguridad para enviar a Bedrock."""
    context = f"""
=== DATOS DE SEGURIDAD AWS - {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} ===

--- AWS SECURITY HUB (Hallazgos activos) ---
{json.dumps(securityhub_data, indent=2, default=str)}

--- AMAZON GUARDDUTY (Findings) ---
{json.dumps(guardduty_data, indent=2, default=str)}

--- AWS CLOUDTRAIL (Eventos recientes - ultimas {LOOKBACK_HOURS}h) ---
{json.dumps(cloudtrail_data, indent=2, default=str)}

--- AWS WAF (WebACLs y reglas) ---
{json.dumps(waf_data, indent=2, default=str)}
"""
    return context


def generate_soc_report(security_context):
    """Genera un informe SOC usando Amazon Bedrock."""
    prompt = f"""Eres un analista SOC senior especializado en seguridad AWS.

Analiza los siguientes datos de seguridad recopilados de multiples servicios AWS y genera un informe SOC completo.

{security_context}

Genera un informe SOC con las siguientes secciones:

1. RESUMEN EJECUTIVO
   - Panorama general de la postura de seguridad.

2. NIVEL DE RIESGO GENERAL
   - Clasificacion: CRITICO / ALTO / MEDIO / BAJO
   - Justificacion breve.

3. HALLAZGOS RELEVANTES
   - Lista priorizada de los hallazgos mas importantes.
   - Incluir severidad, recurso afectado y posible impacto.

4. CORRELACIONES DETECTADAS
   - Relaciones entre hallazgos de distintas fuentes.
   - Patrones de ataque identificados.

5. ACTIVIDAD SOSPECHOSA
   - Eventos de CloudTrail inusuales.
   - Actividad de red detectada por GuardDuty.
   - Actividad WAF relevante.

6. RECOMENDACIONES DE MITIGACION
   - Acciones inmediatas sugeridas.
   - Mejoras de postura de seguridad.

7. PROXIMOS PASOS SOC
   - Investigaciones adicionales necesarias.
   - Escalamientos recomendados.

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
