from scapy.all import *
import time
import random
import config

# ============================================================
# UTILIDADES: CRC-16 y Hamming (7,4)
# ============================================================

def crc16(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if (crc & 1) else crc >> 1
    return crc

def hamming_encode_nibble(nibble: int) -> int:
    d = [(nibble >> i) & 1 for i in range(4)]
    p1 = d[0] ^ d[1] ^ d[3]
    p2 = d[0] ^ d[2] ^ d[3]
    p4 = d[1] ^ d[2] ^ d[3]
    word = [p1, p2, d[0], p4, d[1], d[2], d[3]]
    result = 0
    for i, b in enumerate(word):
        result |= (b << i)
    return result

def hamming_encode_bytes(data: bytes) -> bytes:
    out = bytearray()
    for byte in data:
        lo = hamming_encode_nibble(byte & 0x0F)
        hi = hamming_encode_nibble((byte >> 4) & 0x0F)
        out.append(lo & 0x7F)
        out.append(hi & 0x7F)
    return bytes(out)

# ============================================================
# ARQUITECTURA DEL PROTOCOLO
# ============================================================

class HARQ(Packet):
    name = "HARQ_Protocol"
    fields_desc = [
        ByteField("tipo", 0),
        ByteField("seq", 0),
        LongField("timestamp", 0),
        IntField("telemetry", 0),
        ShortField("checksum_val", 0),
        ShortField("payload_len", 0),
    ]
bind_layers(Ether, HARQ, type=0x9999)

# ============================================================
# MÉTRICAS GLOBALES
# ============================================================

stats_enviados  = 0
stats_exitos    = 0
stats_bytes_ok  = 0
stats_t_recup   = []

# ============================================================
# ESTADO DE BURST LOSS
# ============================================================

_burst_counter = 0

# ============================================================
# REGISTRO AUTOMÁTICO EN EXCEL
# ============================================================

EXCEL_PATH = r"C:\Users\andre\OneDrive\Documents\GilFletes\HARQ_Experimentos.xlsx"

def guardar_en_excel(goodput, eficiencia, t_recup, enviados, exitosos, notas=""):
    try:
        from openpyxl import load_workbook
    except ImportError:
        print("[!] openpyxl no instalado. Ejecutá: pip install openpyxl")
        return

    try:
        wb = load_workbook(EXCEL_PATH)
        ws = wb["Registro"]
    except FileNotFoundError:
        print(f"[!] No se encontró el Excel en:\n    {EXCEL_PATH}")
        print("    Verificá que el archivo esté en esa ruta.")
        return
    except Exception as e:
        print(f"[!] Error abriendo el Excel: {e}")
        return

    # Buscar primera fila vacía (columna B desde fila 7)
    fila_nueva = None
    for row in range(7, 200):
        if ws.cell(row=row, column=2).value is None:
            fila_nueva = row
            break

    if fila_nueva is None:
        print("[!] El Excel está lleno. Agregá más filas en la hoja 'Registro'.")
        return

    fecha_hora = time.strftime("%Y-%m-%d %H:%M:%S")
    perdida    = config.BURST_PROB * 100

    ws.cell(row=fila_nueva, column=2).value  = fecha_hora
    ws.cell(row=fila_nueva, column=3).value  = perdida
    ws.cell(row=fila_nueva, column=4).value  = round(goodput, 4)
    ws.cell(row=fila_nueva, column=5).value  = round(eficiencia, 4)
    ws.cell(row=fila_nueva, column=6).value  = round(t_recup, 6)
    ws.cell(row=fila_nueva, column=7).value  = enviados
    ws.cell(row=fila_nueva, column=8).value  = exitosos
    ws.cell(row=fila_nueva, column=10).value = notas

    try:
        wb.save(EXCEL_PATH)
        print(f"[✓] Resultado guardado en Excel — fila {fila_nueva - 6} "
              f"({fecha_hora}, pérdida={perdida:.0f}%)")
    except PermissionError:
        print("[!] El Excel está abierto en otra ventana. Cerralo y volvé a correr.")
    except Exception as e:
        print(f"[!] Error guardando el Excel: {e}")

# ============================================================
# FUNCIÓN PRINCIPAL DE ENVÍO
# ============================================================

def enviar_mensaje(msg: str, seq: int):
    global stats_enviados, stats_exitos, stats_bytes_ok, _burst_counter

    timeout           = config.TIMEOUT_INICIAL
    confirmado        = False
    t_fallo_detectado = None
    reintentos        = 0

    payload_raw     = msg.encode()
    payload_encoded = hamming_encode_bytes(payload_raw)
    crc             = crc16(payload_encoded)
    plen            = len(payload_encoded)

    while not confirmado:
        # ── Control de reintentos ──────────────────────────────
        if config.MAX_REINTENTOS > 0 and reintentos >= config.MAX_REINTENTOS:
            print(f"[!] Seq={seq}: se agotaron {config.MAX_REINTENTOS} reintentos. Abandonando.")
            return False

        stats_enviados += 1
        reintentos     += 1
        t_micro         = int(time.time() * 1_000_000)

        pkt = (
            Ether(dst=config.DEST_MAC)
            / HARQ(tipo=0, seq=seq, timestamp=t_micro,
                   checksum_val=crc, payload_len=plen)
            / payload_encoded
        )

        sendp(pkt, iface=config.IFACE, verbose=False)
        print(f"-> Seq={seq} | Intento={reintentos} | "
              f"Timeout={timeout:.3f}s | CRC=0x{crc:04X}")

        ans = sniff(
            iface=config.IFACE,
            filter="ether proto 0x9999",
            count=1,
            timeout=timeout,
            lfilter=lambda p: (
                HARQ in p
                and p[HARQ].tipo in (1, 2)
                and p[HARQ].seq == seq
            )
        )

        if ans:
            # ── Simulación de burst loss en el emisor ──────────
            if _burst_counter > 0:
                _burst_counter -= 1
                print(f"[~] BURST activo: ignorando ACK/NACK (ráfaga restante: {_burst_counter})")
                if t_fallo_detectado is None:
                    t_fallo_detectado = time.time()
                print(f"!!! TIMEOUT simulado en Seq={seq}. Penalizando.")
                timeout = min(timeout * config.TIMEOUT_PENALIZACION, config.TIMEOUT_MAX)
                continue

            if config.BURST_PROB > 0.0 and random.random() < config.BURST_PROB:
                _burst_counter = random.randint(config.BURST_MIN_LEN, config.BURST_MAX_LEN)
                print(f"[!] INTERFERENCIA simulada: ignorando ráfaga de {_burst_counter + 1} respuestas.")
                _burst_counter -= 1
                if t_fallo_detectado is None:
                    t_fallo_detectado = time.time()
                timeout = min(timeout * config.TIMEOUT_PENALIZACION, config.TIMEOUT_MAX)
                continue

            # ── Procesar respuesta real ────────────────────────
            respuesta = ans[0][HARQ]

            if respuesta.tipo == 1:
                t_ahora = time.time() * 1_000_000
                rtt     = (t_ahora - respuesta.timestamp) / 1_000_000

                margen  = max(0.05, rtt * 0.5)
                timeout = (config.ALPHA * timeout) + ((1 - config.ALPHA) * (rtt + margen))
                timeout = max(config.TIMEOUT_MIN, min(timeout, config.TIMEOUT_MAX))

                stats_exitos   += 1
                stats_bytes_ok += len(payload_raw)

                if t_fallo_detectado is not None:
                    stats_t_recup.append(time.time() - t_fallo_detectado)
                    t_fallo_detectado = None

                temp = respuesta.telemetry / 100.0
                print(f"<- ACK | Temp RPi={temp:.1f}°C | RTT={rtt*1000:.2f}ms | "
                      f"Timeout ajustado={timeout:.3f}s")
                confirmado = True

            elif respuesta.tipo == 2:
                if t_fallo_detectado is None:
                    t_fallo_detectado = time.time()
                print("<- NACK. Retransmitiendo inmediatamente.")

        else:
            # ── Timeout real: no llegó ninguna respuesta ───────
            if t_fallo_detectado is None:
                t_fallo_detectado = time.time()
            print(f"!!! TIMEOUT en Seq={seq}. Penalizando.")
            timeout = min(timeout * config.TIMEOUT_PENALIZACION, config.TIMEOUT_MAX)

    return True

# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    print("=" * 45)
    print("   CONFIGURACIÓN DEL EXPERIMENTO")
    print("=" * 45)
    print(f"  Interfaz       : {config.IFACE}")
    print(f"  Destino MAC    : {config.DEST_MAC}")
    print(f"  Mensajes       : {len(config.MENSAJES)}")
    print(f"  Reintentos máx : {config.MAX_REINTENTOS} (0=infinito)")
    print(f"  Timeout inicial: {config.TIMEOUT_INICIAL}s")
    print(f"  Alpha          : {config.ALPHA}")
    print(f"  Timeout min/max: {config.TIMEOUT_MIN}s / {config.TIMEOUT_MAX}s")
    print(f"  Penalización   : x{config.TIMEOUT_PENALIZACION}")
    print(f"  Burst prob     : {config.BURST_PROB * 100:.0f}%")
    if config.BURST_PROB > 0:
        print(f"  Burst longitud : {config.BURST_MIN_LEN}–{config.BURST_MAX_LEN} paquetes")
    print("=" * 45)
    print()

    t_inicio = time.time()

    for i, mensaje in enumerate(config.MENSAJES):
        seq = i % 2
        print(f"--- Mensaje {i+1}/{len(config.MENSAJES)}: '{mensaje}' ---")
        exito = enviar_mensaje(mensaje, seq)
        if not exito:
            print(f"[!] '{mensaje}' no pudo entregarse tras {config.MAX_REINTENTOS} intentos.")
        print()

    duracion   = time.time() - t_inicio
    t_rec_prom = (sum(stats_t_recup) / len(stats_t_recup)) if stats_t_recup else 0.0
    goodput    = stats_bytes_ok / duracion
    eficiencia = (stats_exitos / stats_enviados) * 100

    print(f"{'='*45}")
    print("   RESULTADOS DEL PROTOCOLO H-ARQ")
    print(f"{'='*45}")
    print(f"  Goodput               : {goodput:.2f} bytes/s")
    print(f"  Eficiencia            : {eficiencia:.2f}%")
    print(f"  T. Recuperación prom. : {t_rec_prom:.4f} s")
    print(f"  Paquetes enviados     : {stats_enviados}")
    print(f"  Paquetes exitosos     : {stats_exitos}")
    print(f"{'='*45}")
    print()

    # ── Guardar automáticamente en Excel ──────────────────────
    guardar_en_excel(
        goodput    = goodput,
        eficiencia = eficiencia,
        t_recup    = t_rec_prom,
        enviados   = stats_enviados,
        exitosos   = stats_exitos,
    )
