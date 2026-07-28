# EduShield AI - Guion de Demo

## Duración estimada: 3-5 minutos

---

## 1. Introducción (30 seg)

**Texto sugerido:**

> "Hola, les presento EduShield AI, un agente especializado de investigación de seguridad AWS. Su objetivo es automatizar el análisis de hallazgos, eventos y actividad web bloqueada, utilizando IA generativa para generar informes SOC accionables."

---

## 2. Problema (30 seg)

**Texto sugerido:**

> "El problema que resolvemos es el siguiente: los analistas de seguridad deben revisar manualmente múltiples servicios AWS — Security Hub, GuardDuty, CloudTrail, WAF — para entender un incidente. Esto toma tiempo, es propenso a errores y dificulta la respuesta rápida ante amenazas."

---

## 3. Solución (30 seg)

**Texto sugerido:**

> "EduShield AI centraliza esta información automáticamente. Consulta los servicios de seguridad AWS en tiempo real y utiliza Amazon Bedrock con el modelo Nova Lite para generar un informe SOC comprensible y accionable en segundos."

---

## 4. Demo funcional (2-3 min)

### Paso 1: Abrir la demo

- Navegar a: `http://edushield-ai-demo.s3-website-us-east-1.amazonaws.com`
- Mostrar la interfaz con los dos botones de análisis.

### Paso 2: Ejecutar Análisis de Seguridad AWS

- Hacer clic en **🚀 Análisis Seguridad AWS**
- Esperar la respuesta (10-20 seg)
- Mostrar las secciones del informe:
  - Resumen ejecutivo
  - Nivel de riesgo
  - Hallazgos relevantes
  - Correlaciones
  - Recomendaciones

### Paso 3: Ejecutar Análisis Web WAF

- Hacer clic en **🌐 Análisis Web WAF**
- Esperar la respuesta (10-20 seg)
- Destacar:
  - IPs bloqueadas reales
  - Países de origen del tráfico
  - URIs atacadas (mostrar rutas sensibles como /wp-login.php, /.env)
  - Reglas WAF activadas
  - Recomendaciones de mitigación

### Puntos a destacar durante la demo:

- Los datos son **reales** (no simulados)
- El análisis se ejecuta en **tiempo real**
- El informe es generado por **Amazon Bedrock**
- La arquitectura es **100% serverless**
- No requiere acceso a la consola AWS

---

## 5. Arquitectura (30 seg)

**Texto sugerido:**

> "La arquitectura es completamente serverless: un frontend estático en S3, dos funciones Lambda expuestas mediante Function URLs, que consultan Security Hub, GuardDuty, CloudTrail, WAF y CloudWatch Logs Insights. Los datos se envían a Amazon Bedrock para generar el informe final."

---

## 6. Cierre (30 seg)

**Texto sugerido:**

> "EduShield AI reduce el tiempo de investigación de seguridad, centraliza evidencias dispersas y convierte datos técnicos complejos en decisiones accionables. Esto permite que equipos pequeños puedan mantener una postura de seguridad proactiva sin necesidad de ser expertos en cada servicio AWS."

---

## Tips para la presentación

- Tener la demo abierta antes de comenzar para evitar tiempos de carga.
- Si el primer análisis tarda (cold start de Lambda), mencionarlo: "La primera invocación puede tardar unos segundos por el cold start de Lambda."
- Resaltar que los hallazgos son de un entorno real, no datos de prueba.
- Mencionar los servicios AWS utilizados (cuenta como criterio de evaluación).
- Mencionar que se desarrolló usando Kiro como IDE de desarrollo.
