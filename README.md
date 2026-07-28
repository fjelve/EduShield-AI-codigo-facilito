# 🛡️ EduShield AI
## AWS Security Investigation Agent

EduShield AI es un agente especializado de ciberseguridad diseñado para analizar automáticamente eventos, hallazgos y actividad sospechosa en entornos AWS. La solución consulta servicios reales de seguridad como AWS Security Hub, Amazon GuardDuty, AWS CloudTrail, AWS WAF y CloudWatch Logs Insights, y utiliza Amazon Bedrock para generar informes SOC comprensibles, accionables y listos para apoyar la toma de decisiones.

---

## 🚀 Demo en línea

🔗 **Demo online:**
[EduShield AI Demo](http://edushield-ai-demo.s3-website-us-east-1.amazonaws.com)

---

## 🎯 Reto seleccionado

**Reto 3: Agentes especializados**

EduShield AI responde al desafío de construir un agente especializado que utiliza modelos de IA, herramientas cloud, datos externos y automatización para resolver un problema concreto: la investigación de eventos de seguridad en AWS.

---

## 🧩 Problema que resuelve

Los equipos de ciberseguridad reciben grandes volúmenes de información desde múltiples fuentes:

- AWS Security Hub
- Amazon GuardDuty
- AWS CloudTrail
- AWS WAF
- CloudWatch Logs
- Eventos de infraestructura
- Actividad web bloqueada
- Cambios administrativos
- Hallazgos de configuración

El problema es que esta información suele estar distribuida en distintas consolas y servicios, lo que incrementa el tiempo de análisis, dificulta la correlación y retrasa la respuesta ante posibles incidentes.

En entornos educacionales, empresariales o de desarrollo, donde los equipos suelen ser reducidos y los sistemas están expuestos permanentemente a Internet, esta demora puede impactar directamente la continuidad operacional, la protección de datos y la postura de seguridad.

---

## 💡 Solución propuesta

EduShield AI centraliza y analiza automáticamente información de seguridad desde AWS, generando reportes SOC mediante IA generativa.

La solución permite ejecutar dos tipos de análisis:

### 1. Análisis General de Seguridad AWS

Este agente consulta:

- AWS Security Hub
- Amazon GuardDuty
- AWS CloudTrail
- AWS WAF
- Amazon Bedrock

El objetivo es generar un informe de seguridad general con:

- Resumen ejecutivo
- Riesgo general
- Hallazgos relevantes
- Correlaciones detectadas
- Actividad web sospechosa
- Recomendaciones de mitigación
- Próximos pasos SOC

### 2. Análisis Web WAF

Este agente consulta logs reales de AWS WAF desde CloudWatch Logs Insights para identificar actividad web bloqueada.

El análisis WAF permite identificar:

- IPs bloqueadas
- Países de origen
- Reglas WAF activadas
- URIs atacadas
- Patrones de bots
- Reconocimiento web
- Intentos contra rutas sensibles como `/wp-login.php`, `/.env`, `/robots.txt`, `/sitemap` o `/ip`

---

## 🧠 ¿Por qué es un agente especializado?

EduShield AI no es un chatbot genérico. Es un agente diseñado para un contexto específico: investigación de seguridad en AWS.

El agente:

- Consulta fuentes reales de seguridad.
- Correlaciona datos provenientes de múltiples servicios.
- Interpreta hallazgos técnicos.
- Genera análisis en lenguaje natural.
- Entrega recomendaciones accionables.
- Reduce la necesidad de copiar y pegar alertas manualmente.
- Permite a una persona no especializada comprender rápidamente el estado de seguridad.

---

## 🏗️ Arquitectura

```text
 ┌─────────────────────┐
 │   Sitio Web S3      │
 │   EduShield AI UI   │
 └──────────┬──────────┘
            │
            ▼
 ┌─────────────────────────┐
 │ AWS Lambda Function URL │
 └──────────┬──────────────┘
            │
 ┌──────────┼──────────────────┐
 ▼          ▼                  ▼
┌──────────────┐ ┌──────────────┐ ┌──────────────┐
│ Security Hub │ │  GuardDuty   │ │  CloudTrail  │
└──────────────┘ └──────────────┘ └──────────────┘
            │
            ▼
     ┌──────────────┐
     │   AWS WAF    │
     └──────────────┘
            │
            ▼
 ┌──────────────────────┐
 │   CloudWatch Logs    │
 │      Insights        │
 └──────────┬───────────┘
            │
            ▼
 ┌──────────────────────┐
 │   Amazon Bedrock     │
 │     Nova Lite        │
 └──────────┬───────────┘
            │
            ▼
 ┌──────────────────────┐
 │    Informe SOC       │
 │  generado por IA     │
 └──────────────────────┘
```

---

## 🧱 Componentes principales

### Frontend

El frontend está construido como una página web estática en Amazon S3.

Incluye dos acciones principales:

- `🚀 Análisis Seguridad AWS`
- `🌐 Análisis Web WAF`

El usuario puede ejecutar análisis directamente desde el navegador sin necesidad de utilizar la consola de AWS.

---

### Lambda de análisis general

La primera Lambda consulta información de:

- AWS Security Hub
- Amazon GuardDuty
- AWS CloudTrail
- AWS WAF
- Amazon Bedrock

Esta función genera un informe general de postura de seguridad e incidentes detectados.

---

### Lambda de análisis WAF

La segunda Lambda consulta logs reales de AWS WAF desde CloudWatch Logs Insights.

Ejecuta consultas para identificar:

- Eventos bloqueados recientes
- Top IPs bloqueadas
- Top países
- Top URIs atacadas
- Reglas WAF más activadas

Luego envía esa información a Amazon Bedrock para generar una interpretación SOC.

---

### Amazon Bedrock

Amazon Bedrock se utiliza como motor de IA generativa.

El modelo analiza los hallazgos técnicos y genera reportes en lenguaje natural, orientados a:

- Equipos SOC
- Equipos de infraestructura
- Responsables de seguridad
- Comités técnicos o ejecutivos

---

## ☁️ Servicios AWS utilizados

| Servicio | Uso |
|----------|-----|
| **Amazon S3** | Hosting estático del frontend |
| **AWS Lambda** | Ejecución serverless de los agentes |
| **AWS Lambda Function URL** | Exposición HTTP pública controlada para la demo |
| **Amazon Bedrock** | Generación del análisis SOC mediante IA |
| **Amazon GuardDuty** | Detección de amenazas |
| **AWS Security Hub** | Hallazgos de postura de seguridad |
| **AWS CloudTrail** | Eventos de auditoría y acciones administrativas |
| **AWS WAF** | Protección de aplicaciones web |
| **Amazon CloudWatch Logs Insights** | Consulta de logs reales de WAF |
| **AWS IAM** | Permisos y control de acceso |

---

## 🧪 Funcionalidades implementadas

### Análisis General AWS

- Obtiene hallazgos desde Security Hub.
- Consulta findings desde GuardDuty.
- Revisa eventos recientes en CloudTrail.
- Enumera WebACLs y reglas de AWS WAF.
- Envía el contexto a Amazon Bedrock.
- Genera informe SOC en lenguaje natural.

### Análisis Web WAF

- Consulta logs reales desde CloudWatch Logs Insights.
- Filtra eventos con acción `BLOCK`.
- Agrupa eventos por:
  - Regla WAF
  - País
  - URI
  - IP origen
- Detecta patrones de actividad web sospechosa.
- Genera interpretación SOC mediante Amazon Bedrock.

---

## 🔎 Ejemplos de hallazgos detectados

Durante las pruebas, el agente fue capaz de analizar eventos relacionados con:

- Sondeo de puertos en EC2.
- Recomendaciones de Security Hub.
- Accesos a secretos registrados en CloudTrail.
- WebACLs activos en AWS WAF.
- Solicitudes web bloqueadas por reglas administradas.
- Tráfico hacia rutas sensibles como:
  - `/wp-login.php`
  - `/.env`
  - `/robots.txt`
  - `/sitemap`
  - `/ip`

---

## 📊 Valor para el negocio

EduShield AI aporta valor en entornos educacionales, empresariales y de desarrollo porque:

- Reduce el tiempo de análisis de incidentes.
- Centraliza información dispersa.
- Facilita la interpretación de eventos técnicos.
- Ayuda a priorizar acciones de mitigación.
- Mejora la capacidad de respuesta del equipo SOC.
- Convierte datos complejos en reportes entendibles.
- Permite demostrar postura de seguridad frente a auditorías o comités.

---

## 🧠 Impacto tecnológico

El proyecto responde a una necesidad real: la dificultad de correlacionar hallazgos de seguridad distribuidos en múltiples servicios AWS.

En lugar de obligar al analista a revisar manualmente distintas consolas, EduShield AI automatiza la recolección, correlación e interpretación de datos.

Esto permite que equipos pequeños puedan obtener rápidamente una visión ejecutiva y técnica de la situación de seguridad.

---

## ✨ Innovación

La innovación principal de EduShield AI está en combinar:

- Datos reales de seguridad cloud.
- Serverless computing.
- Logs de actividad web.
- CloudWatch Logs Insights.
- IA generativa.
- Análisis SOC automatizado.

A diferencia de dashboards tradicionales, EduShield AI no solo muestra datos: **los interpreta**.

El agente transforma eventos técnicos en información accionable, entregando contexto, riesgo, correlaciones y próximos pasos.

---

## ⚙️ Estructura del repositorio

```
EduShield-AI/
│
├── frontend/
│   └── index.html
│
├── lambda-security/
│   └── lambda_function.py
│
├── lambda-waf/
│   └── lambda_function.py
│
├── docs/
│   ├── architecture.png
│   └── demo-script.md
│
└── README.md
```

---

## 🖥️ Instalación y despliegue

### 1. Frontend

El archivo `index.html` se despliega en un bucket S3 con Static Website Hosting habilitado.

Configuración básica:

```
Bucket: edushield-ai-demo
Index document: index.html
```

---

### 2. Lambda de análisis general

Crear una función Lambda con runtime:

```
Python 3.12
```

Permisos requeridos:

```
SecurityAudit
AmazonGuardDutyReadOnlyAccess
AWSCloudTrail_ReadOnlyAccess
AWSWAFFullAccess
AmazonBedrockFullAccess
```

---

### 3. Lambda WAF Logs

Crear una segunda función Lambda con runtime:

```
Python 3.12
```

Permisos requeridos:

```
CloudWatchLogsReadOnlyAccess
AmazonBedrockFullAccess
```

Variables de entorno:

```
WAF_LOG_GROUPS=aws-waf-logs-portal-corporativo,aws-waf-logs-dai-api-prod,aws-waf-logs-intranet
WAF_LOOKBACK_MINUTES=15
```

---

### 4. Function URLs

Ambas Lambdas se exponen mediante Lambda Function URL.

Configuración:

```
Auth type: NONE
CORS: Enabled
Allowed origins: *
Allowed methods: GET, POST
Allowed headers: *
```

> ⚠️ Para un entorno productivo se recomienda restringir el origen, proteger el endpoint y aplicar autenticación.

---

## 🔐 Consideraciones de seguridad

Este proyecto fue construido para fines de demostración en hackathon.

Para un entorno productivo se recomienda:

- No dejar Function URLs públicas sin autenticación.
- Restringir CORS al dominio autorizado.
- Utilizar IAM o Amazon Cognito para autenticación.
- Enmascarar IPs públicas en la interfaz.
- Aplicar principio de mínimo privilegio en roles IAM.
- Definir límites de uso de Amazon Bedrock.
- Crear alarmas de presupuesto en AWS Budgets.
- Registrar auditoría de invocaciones.

---

## 💰 Consideraciones de costo

El proyecto usa servicios de bajo costo para una demo controlada:

- S3 sirve solo un archivo estático.
- Lambda cobra por invocación y duración.
- Bedrock cobra por tokens de entrada y salida.
- CloudWatch Logs Insights puede generar coste según el volumen consultado.

Para controlar el gasto se recomienda:

- Usar ventanas cortas de consulta WAF.
- Configurar `WAF_LOOKBACK_MINUTES=15`.
- Crear presupuestos en AWS Budgets.
- Apagar Function URLs tras la evaluación.
- Eliminar recursos si ya no se utilizarán.

---

## 🎥 Guion sugerido para vídeo de presentación

### 1. Introducción

EduShield AI es un agente especializado de investigación de seguridad AWS que automatiza el análisis de hallazgos, eventos y actividad web bloqueada.

### 2. Problema

Los analistas deben revisar manualmente múltiples servicios AWS para entender un incidente. Esto toma tiempo y dificulta la respuesta rápida.

### 3. Solución

EduShield AI consulta Security Hub, GuardDuty, CloudTrail, WAF y CloudWatch Logs, y utiliza Amazon Bedrock para generar informes SOC accionables.

### 4. Demo funcional

Mostrar la web pública en S3.

Ejecutar:
```
🚀 Análisis Seguridad AWS
```

Luego ejecutar:
```
🌐 Análisis Web WAF
```

Mostrar evidencia real:
```
IPs bloqueadas
Países detectados
Reglas WAF activadas
URIs atacadas
```

### 5. Cierre

EduShield AI reduce el tiempo de investigación, centraliza evidencias y convierte datos técnicos en decisiones accionables.

---

## 🧭 Futuras mejoras

- Integración con Jira o ServiceDesk.
- Creación automática de tickets.
- Integración con Slack o Microsoft Teams.
- Autenticación con Amazon Cognito.
- Dashboard histórico.
- Correlación con VPC Flow Logs.
- Integración con AWS Security Lake.
- Uso de RAG con CIS Benchmark, NIST y AWS Well-Architected.
- Generación automática de reportes PDF.
- Modo multi-cuenta con AWS Organizations.

---

## 🏁 Conclusión

EduShield AI demuestra cómo un agente especializado puede transformar datos dispersos de seguridad cloud en inteligencia accionable.

La solución combina servicios serverless, seguridad AWS e IA generativa para apoyar a equipos SOC, infraestructura y ciberseguridad en la detección, análisis y respuesta frente a eventos reales.

Este proyecto cumple con el reto de agentes especializados al utilizar herramientas, datos reales y modelos de IA para resolver un problema concreto y relevante en organizaciones modernas.

---

## 👤 Autor

```
Frank Jelve
Especialista de Ciberseguridad y Comunicaciones
```

---

## 📄 Licencia

Este proyecto se entrega con fines demostrativos para hackathon.
