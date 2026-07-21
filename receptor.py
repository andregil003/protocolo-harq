from scapy.all import *
import time
import config_receptor as config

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

def hamming_decode_nibble(word: int) -> tuple:
    bits = [(word >> i) & 1 for i in range(7)]
    s1 = bits[0] ^ bits[2] ^ bits[4] ^ bits[6]
    s2 = bits[1] ^ bits[2] ^ bits[5] ^ bits[6]
    s4 = bits[3] ^ bits[4] ^ bits[5] ^ bits[6]
    sindrome = s1 | (s2 << 1) | (s4 << 2)

    hubo_error    = sindrome != 0
    es_corregible = hubo_error

    if hubo_error:
        pos = sindrome - 1
        if 0 <= pos < 7:
            bits[pos] ^= 1

    d = [bits[2], bits[4], bits[5], bits[6]]
    nibble = d[0] | (d[1] << 1) | (d[2] << 2) | (d[3] << 3)
    return nibble, hubo_error, es_corregible

def hamming_decode_bytes(data: bytes) -> tuple:
    out               = bytearray()
    error_global      = False
    corregible_global = True

    for i in range(0, len(data), 2):
        lo_word = data[i]
        hi_word = data[i + 1] if (i + 1) < len(data) else 0

        lo, err_lo, ok_lo = hamming_decode_nibble(lo_word)
        hi, err_hi, ok_hi = hamming_decode_nibble(hi_word)

        if err_lo or err_hi:
            error_global = True
        if not ok_lo or not ok_hi:
            corregible_global = False

        out.append(lo | (hi << 4))

    return bytes(out), error_global, corregible_global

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
# TELEMETRÍA REAL
# ============================================================

def get_temp() -> int:
    try:
        with open("/sys/class/thermal/thermal_zone0/temp", "r") as f:
            return int(float(f.read()) / 10)
    except:
        return 0

# ============================================================
# RESPUESTA AL EMISOR
# ============================================================

def send_res(orig, tipo: int):
    res = (
        Ether(dst=orig[Ether].src)
        / HARQ(
            tipo=tipo,
            seq=orig[HARQ].seq,
            timestamp=orig[HARQ].timestamp,
            telemetry=get_temp(),
            checksum_val=0,
            payload_len=0
        )
    )
    sendp(res, iface=config.IFACE, verbose=False)

# ============================================================
# ESTADO GLOBAL
# ============================================================

EXPECTED_SEQ = 0

# ============================================================
# MANEJADOR
# ============================================================

def make_handler(total: int):
    recibidos = [0]
    _stop     = [False]

    def handle_pkt(pkt):
        global EXPECTED_SEQ

        if HARQ not in pkt or pkt[HARQ].tipo != 0:
            return

        if Raw not in pkt:
            print("[!] Paquete sin payload. Descartando.")
            return

        raw_completo    = bytes(pkt[Raw].load)
        real_len        = pkt[HARQ].payload_len
        payload_encoded = raw_completo[:real_len]

        crc_recibido  = pkt[HARQ].checksum_val
        crc_calculado = crc16(payload_encoded)

        if crc_recibido != crc_calculado:
            payload_decoded, hubo_error, fue_corregible = hamming_decode_bytes(payload_encoded)
            if fue_corregible:
                print("[~] Error de 1 bit corregido por Hamming. Procesando.")
            else:
                print("[!] Error irrecuperable (CRC falló, Hamming no puede corregir). NACK.")
                send_res(pkt, 2)
                return
        else:
            payload_decoded, _, _ = hamming_decode_bytes(payload_encoded)

        seq_recibido = pkt[HARQ].seq

        if seq_recibido == EXPECTED_SEQ:
            msg = payload_decoded.decode(errors='ignore')
            print(f"[+] Paquete OK | Seq={seq_recibido} | Msg: '{msg}'")
            send_res(pkt, 1)
            EXPECTED_SEQ = 1 - EXPECTED_SEQ
            recibidos[0] += 1

            if total > 0 and recibidos[0] >= total:
                print(f"[*] Recibidos {recibidos[0]}/{total} paquetes. Finalizando.")
                _stop[0] = True
        else:
            print(f"[?] Duplicado (Seq={seq_recibido}, esperaba {EXPECTED_SEQ}). Re-enviando ACK.")
            send_res(pkt, 1)

    def should_stop(pkt):
        return _stop[0]

    return handle_pkt, should_stop

# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    modo = (f"esperando {config.TOTAL_PAQUETES} paquetes"
            if config.TOTAL_PAQUETES > 0
            else "modo continuo — Ctrl+C para detener")

    print(f"[*] Interfaz  : {config.IFACE}")
    print(f"[*] Modo      : {modo}")
    print()

    handler, stopper = make_handler(config.TOTAL_PAQUETES)

    sniff(
        iface=config.IFACE,
        filter="ether proto 0x9999",
        prn=handler,
        stop_filter=stopper if config.TOTAL_PAQUETES > 0 else None
    )

    print("[*] Receptor finalizado.")