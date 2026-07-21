# ============================================================
# ARCHIVO DE CONFIGURACIÓN — RECEPTOR H-ARQ
# ============================================================

# Interfaz de red donde escuchar paquetes.
# En la Raspberry Pi conectada por Ethernet directo, siempre es "eth0".
# Si usás Wi-Fi sería "wlan0". Para ver tus interfaces: ip link show
IFACE = "eth0"

# Cantidad de paquetes a recibir antes de cerrar automáticamente.
# - 0: escucha indefinidamente hasta que presionés Ctrl+C (recomendado para experimentos largos).
# - 5: cierra solo después de recibir 5 paquetes exitosos.
# Para las fases de experimentación dejalo en 0 y cerralo vos cuando el emisor termine.
TOTAL_PAQUETES = 0