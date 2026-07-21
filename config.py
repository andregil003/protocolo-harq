# ============================================================
# ARCHIVO DE CONFIGURACIÓN — PROTOCOLO H-ARQ
# ============================================================
# Modificá este archivo para controlar todos los parámetros
# del experimento. No necesitás tocar emisor.py.
# ============================================================

# ------------------------------------------------------------
# RED
# ------------------------------------------------------------

# Nombre exacto de la interfaz según Scapy (no el nombre de Windows).
# Para ver tus interfaces: abrí Python y corré:
#   from scapy.all import show_interfaces; show_interfaces()
# Valores posibles: cualquier nombre de interfaz que aparezca en esa lista.
IFACE = "Realtek USB GbE Family Controller #2"

# Dirección MAC de la Raspberry Pi (destino).
# Para verla en la RPi: ip link show eth0
# Formato: "xx:xx:xx:xx:xx:xx" o "xx-xx-xx-xx-xx-xx"
DEST_MAC = "d8:3a:dd:b2:ed:7d"

# ------------------------------------------------------------
# MENSAJES A ENVIAR
# ------------------------------------------------------------

# Lista de strings que el emisor va a transmitir, en orden.
# Podés poner los que quieras. Cada uno se envía como un paquete.
# Ejemplo con 3 mensajes: ["Hola", "Datos sensor", "Fin"]
MENSAJES = [
    "Msg 1: Inicio",
    "Msg 2: Datos UNIS",
    "Msg 3: Sensor OK",
    "Msg 4: Ruido Test",
    "Msg 5: Final",
]

# ------------------------------------------------------------
# TIMEOUT ADAPTATIVO (Algoritmo de Jacobson)
# ------------------------------------------------------------

# Tiempo de espera inicial antes de considerar que un paquete se perdió.
# Unidad: segundos.
# - Muy bajo (ej: 0.1): retransmite rápido pero puede confundirse con demoras normales.
# - Muy alto (ej: 5.0): espera mucho antes de retransmitir, lento ante pérdidas.
# - Recomendado para Ethernet local: entre 0.5 y 2.0
TIMEOUT_INICIAL = 1.0

# Factor de suavizado para el timeout adaptativo.
# Controla qué tanto peso tiene el timeout anterior vs el RTT nuevo.
# Rango válido: 0.0 a 1.0
# - Cercano a 1.0 (ej: 0.9): el timeout cambia MUY LENTO, más estable pero menos reactivo.
# - Cercano a 0.0 (ej: 0.1): el timeout cambia MUY RÁPIDO, reactivo pero inestable.
# - Recomendado: 0.8
ALPHA = 0.8

# Tiempo máximo al que puede llegar el timeout aunque siga creciendo.
# Unidad: segundos.
# - Evita que una ráfaga larga haga que el emisor espere indefinidamente.
# - Si lo ponés muy bajo, el emisor puede retransmitir antes de que el canal se recupere.
TIMEOUT_MAX = 3.0

# Tiempo mínimo del timeout aunque el RTT sea muy bajo.
# Unidad: segundos.
# - Evita que el timeout baje tanto que el emisor retransmita sin dar tiempo al receptor.
TIMEOUT_MIN = 0.1

# Factor de penalización cuando ocurre un timeout (paquete perdido sin respuesta).
# El timeout actual se multiplica por este valor.
# - 1.0: no penaliza (no recomendado, puede llenar el canal con retransmisiones).
# - 1.5: penalización moderada (recomendado).
# - 2.0: penalización agresiva, espera el doble cada vez que hay pérdida.
TIMEOUT_PENALIZACION = 1.5

# ------------------------------------------------------------
# CONTROL DE REINTENTOS
# ------------------------------------------------------------

# Número máximo de veces que el emisor intenta enviar un paquete antes de abandonarlo.
# - 1: no reintenta, si falla una vez lo abandona.
# - 5: reintenta hasta 5 veces (recomendado para experimentos).
# - 0: reintenta infinitamente (¡cuidado! puede colgarse si el canal falla permanentemente).
MAX_REINTENTOS = 5

# ------------------------------------------------------------
# SIMULACIÓN DE PÉRDIDA DE PAQUETES (BURST LOSS)
# Solo afecta al emisor. El receptor no se modifica.
# ------------------------------------------------------------

# Probabilidad de que el emisor "simule" que el paquete que acaba de enviar
# se perdió en el canal, ignorando el ACK aunque haya llegado.
# Rango: 0.0 a 1.0
# - 0.0:  sin pérdidas simuladas (canal perfecto, para prueba base).
# - 0.1:  10% de probabilidad de pérdida por paquete (pérdida moderada).
# - 0.3:  30% de probabilidad (canal muy ruidoso).
# - 1.0:  siempre pierde (el emisor nunca acepta ACKs, solo para pruebas extremas).
BURST_PROB = 0.3

# Cuando se activa una pérdida, cuántos ACKs consecutivos ignora el emisor.
# Simula una ráfaga de interferencia que dura varios paquetes.
# - 1: pérdida de un solo paquete.
# - 3: ráfaga corta (recomendado para simular interferencia electromagnética).
# - 8: ráfaga larga, estressa el protocolo al máximo.
# Este valor es el MÍNIMO de la ráfaga. El máximo es BURST_MAX_LEN.
BURST_MIN_LEN = 3

# Máximo de ACKs consecutivos que se ignoran en una ráfaga.
# Debe ser >= BURST_MIN_LEN.
BURST_MAX_LEN = 5