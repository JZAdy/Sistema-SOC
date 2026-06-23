#!/bin/bash
# ================================================================
#  SOC — Security Operations Center | Kali Linux
#  Herramientas: Wireshark (tshark) · Nmap · Suricata
# ================================================================

SOC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="$SOC_DIR/logs"
REPORT_DIR="$SOC_DIR/reports"
CAP_DIR="$SOC_DIR/captures"
RULES_DIR="$SOC_DIR/rules"
SURI_DIR="$SOC_DIR/suricata"

# ── Colores ──────────────────────────────────────────────────
RED='\033[0;31m';    GREEN='\033[0;32m';   YELLOW='\033[1;33m'
BLUE='\033[0;34m';   CYAN='\033[0;36m';    MAGENTA='\033[0;35m'
WHITE='\033[1;37m';  DIM='\033[2m';        BOLD='\033[1m'
RESET='\033[0m';     BG_RED='\033[41m';    BG_GREEN='\033[42m'
BG_BLUE='\033[44m'

# ── UI helpers ───────────────────────────────────────────────
clear_screen() { clear; }

print_line() { printf '%*s\n' 70 '' | tr ' ' "${1:--}"; }

print_header() {
    clear_screen
    echo -e "${CYAN}"
    echo "  ███████╗ ██████╗  ██████╗      ██████╗ ██████╗ ███████╗"
    echo "  ██╔════╝██╔═══██╗██╔════╝     ██╔═══██╗██╔══██╗██╔════╝"
    echo "  ███████╗██║   ██║██║          ██║   ██║██████╔╝███████╗"
    echo "  ╚════██║██║   ██║██║          ██║   ██║██╔═══╝ ╚════██║"
    echo "  ███████║╚██████╔╝╚██████╗     ╚██████╔╝██║     ███████║"
    echo "  ╚══════╝ ╚═════╝  ╚═════╝      ╚═════╝ ╚═╝     ╚══════╝"
    echo -e "${RESET}"
    echo -e "  ${DIM}Wireshark · Nmap · Suricata — Kali Linux${RESET}"
    print_line "─"
    echo -e "  ${DIM}Host:${RESET} $(hostname)  ${DIM}IP:${RESET} $(hostname -I 2>/dev/null | awk '{print $1}')  ${DIM}Fecha:${RESET} $(date '+%d/%m/%Y %H:%M:%S')  ${DIM}Usuario:${RESET} $(whoami)"
    print_line "─"
}

status_badge() {
    case "$1" in
        OK)      echo -e "${BG_GREEN}${WHITE} OK ${RESET}" ;;
        ALERTA)  echo -e "\033[43m\033[30m ALERTA \033[0m" ;;
        CRITICO) echo -e "${BG_RED}${WHITE} CRÍTICO ${RESET}" ;;
        OFF)     echo -e "${DIM}[ OFF ]${RESET}" ;;
        *)       echo -e "${DIM}[$1]${RESET}" ;;
    esac
}

pause()   { echo ""; echo -e "${DIM}  Presiona [ENTER] para continuar...${RESET}"; read -r; }
confirm() { echo -ne "${YELLOW}  ⚠ $1 [s/N]: ${RESET}"; read -r a; [[ "$a" =~ ^[sS]$ ]]; }

log_event() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [$1] $2" >> "$LOG_DIR/soc_events.log"
}

# ── Verificación de herramientas ─────────────────────────────
check_tools() {
    local missing=()
    command -v tshark   &>/dev/null || missing+=("tshark (wireshark)")
    command -v nmap     &>/dev/null || missing+=("nmap")
    command -v suricata &>/dev/null || missing+=("suricata")

    if [[ ${#missing[@]} -gt 0 ]]; then
        echo -e "\n  ${YELLOW}━━ Herramientas faltantes ━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
        for t in "${missing[@]}"; do
            echo -e "  ${RED}✘${RESET} $t"
        done
        echo ""
        echo -e "  ${DIM}Instalar con:${RESET}"
        echo -e "  ${CYAN}sudo apt install -y wireshark tshark nmap suricata${RESET}"
        echo ""
    fi
}

get_iface() {
    # Devuelve la interfaz activa principal
    ip route 2>/dev/null | awk '/default/{print $5; exit}' || echo "eth0"
}

# ================================================================
#  MÓDULO 1 — WIRESHARK / TSHARK
# ================================================================
module_wireshark() {
    while true; do
        print_header
        echo -e "  ${BOLD}${WHITE}[ 1 ] WIRESHARK / TSHARK — Captura y Análisis${RESET}\n"
        echo -e "  ${BOLD}a)${RESET}  Captura rápida (30s) y resumen"
        echo -e "  ${BOLD}b)${RESET}  Captura a archivo .pcap"
        echo -e "  ${BOLD}c)${RESET}  Analizar .pcap existente"
        echo -e "  ${BOLD}d)${RESET}  Estadísticas de protocolos"
        echo -e "  ${BOLD}e)${RESET}  Top IPs por tráfico"
        echo -e "  ${BOLD}f)${RESET}  Filtrar tráfico sospechoso"
        echo -e "  ${BOLD}g)${RESET}  Abrir captura en Wireshark GUI"
        echo -e "  ${BOLD}0)${RESET}  Volver"
        echo ""
        echo -ne "  Opción: "
        read -r opt

        local iface
        iface=$(get_iface)

        case "$opt" in

        # ── Captura rápida ────────────────────────────────────
        a)
            print_header
            echo -e "  ${CYAN}━━ Captura Rápida (30 segundos) ━━━━━━━━━━━━━━━━━━━━━${RESET}"
            echo -ne "  Interfaz [${iface}]: "; read -r iface_in
            iface="${iface_in:-$iface}"
            echo -e "\n  ${DIM}Capturando en $iface durante 30s...${RESET}\n"

            if ! command -v tshark &>/dev/null; then
                echo -e "  ${RED}✘ tshark no instalado${RESET}"; pause; continue
            fi

            tshark -i "$iface" -a duration:30 -q \
                -z io,phs \
                -z conv,ip \
                2>/dev/null | head -60 | sed 's/^/  /'

            log_event "INFO" "Captura rápida en $iface (30s)"
            pause ;;

        # ── Captura a .pcap ───────────────────────────────────
        b)
            print_header
            echo -e "  ${CYAN}━━ Captura a Archivo .pcap ━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
            echo -ne "  Interfaz [${iface}]: "; read -r iface_in
            iface="${iface_in:-$iface}"
            echo -ne "  Duración en segundos [60]: "; read -r dur
            dur="${dur:-60}"
            local pcap_file="$CAP_DIR/capture_$(date '+%Y%m%d_%H%M%S').pcap"
            echo -ne "  Filtro BPF (vacío = todo) [ej: tcp port 80]: "; read -r bpf

            echo -e "\n  ${DIM}Capturando ${dur}s en $iface → $pcap_file${RESET}"
            echo -e "  ${DIM}Ctrl+C para detener antes${RESET}\n"

            if [[ -n "$bpf" ]]; then
                tshark -i "$iface" -a duration:"$dur" -w "$pcap_file" -f "$bpf" 2>/dev/null
            else
                tshark -i "$iface" -a duration:"$dur" -w "$pcap_file" 2>/dev/null
            fi

            echo -e "\n  ${GREEN}✔ Captura guardada: $pcap_file${RESET}"
            local size
            size=$(du -sh "$pcap_file" 2>/dev/null | cut -f1)
            echo -e "  ${DIM}Tamaño: $size${RESET}"
            log_event "INFO" "Captura guardada: $pcap_file ($size)"
            pause ;;

        # ── Analizar .pcap ────────────────────────────────────
        c)
            print_header
            echo -e "  ${CYAN}━━ Analizar Archivo .pcap ━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
            echo -e "  ${DIM}Capturas disponibles:${RESET}"
            ls -1 "$CAP_DIR"/*.pcap 2>/dev/null | sed 's/^/    /' || \
                echo -e "  ${DIM}  (ninguna)${RESET}"
            echo ""
            echo -ne "  Ruta del archivo .pcap: "; read -r pcap_in
            [[ ! -f "$pcap_in" ]] && echo -e "  ${RED}Archivo no encontrado${RESET}" && pause && continue

            echo -e "\n  ${CYAN}━━ Resumen General ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
            tshark -r "$pcap_in" -q -z io,stat,0 2>/dev/null | head -20 | sed 's/^/  /'

            echo -e "\n  ${CYAN}━━ Conversaciones IP ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
            tshark -r "$pcap_in" -q -z conv,ip 2>/dev/null | head -20 | sed 's/^/  /'

            echo -e "\n  ${CYAN}━━ Protocolos detectados ━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
            tshark -r "$pcap_in" -q -z io,phs 2>/dev/null | head -30 | sed 's/^/  /'

            echo -e "\n  ${CYAN}━━ Primeros 15 paquetes ━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
            tshark -r "$pcap_in" -c 15 2>/dev/null | sed 's/^/  /'

            log_event "INFO" "Análisis de $pcap_in"
            pause ;;

        # ── Estadísticas de protocolos ────────────────────────
        d)
            print_header
            echo -e "  ${CYAN}━━ Estadísticas de Protocolos en Vivo (20s) ━━━━━━━━━${RESET}"
            echo -ne "  Interfaz [${iface}]: "; read -r iface_in
            iface="${iface_in:-$iface}"
            echo -e "\n  ${DIM}Analizando 20s...${RESET}\n"
            tshark -i "$iface" -a duration:20 -q -z io,phs 2>/dev/null | sed 's/^/  /'
            log_event "INFO" "Estadísticas de protocolos en $iface"
            pause ;;

        # ── Top IPs ───────────────────────────────────────────
        e)
            print_header
            echo -e "  ${CYAN}━━ Top IPs por Tráfico (15s) ━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
            echo -ne "  Interfaz [${iface}]: "; read -r iface_in
            iface="${iface_in:-$iface}"
            echo -e "\n  ${DIM}Capturando 15s...${RESET}\n"

            tshark -i "$iface" -a duration:15 -q -z conv,ip 2>/dev/null | \
                grep -v "^=\|^Filter\|^IPv4\|^$\|frames" | \
                sort -k3 -rn | head -15 | \
                awk '{printf "  %-22s ↔ %-22s  %s pkts\n", $1, $3, $5}' 2>/dev/null

            log_event "INFO" "Top IPs capturadas en $iface"
            pause ;;

        # ── Filtrar tráfico sospechoso ────────────────────────
        f)
            print_header
            echo -e "  ${CYAN}━━ Filtros de Tráfico Sospechoso ━━━━━━━━━━━━━━━━━━━━${RESET}"
            echo -ne "  Interfaz [${iface}]: "; read -r iface_in
            iface="${iface_in:-$iface}"
            echo ""
            echo -e "  ${BOLD}1)${RESET} Escaneos SYN (posible nmap)"
            echo -e "  ${BOLD}2)${RESET} Tráfico DNS inusual"
            echo -e "  ${BOLD}3)${RESET} Conexiones a puertos no estándar"
            echo -e "  ${BOLD}4)${RESET} Tráfico ICMP excesivo (ping flood)"
            echo -e "  ${BOLD}5)${RESET} Credenciales en texto plano (FTP/Telnet/HTTP)"
            echo -ne "\n  Filtro: "; read -r fopt

            local display_filter=""
            case "$fopt" in
                1) display_filter="tcp.flags.syn==1 && tcp.flags.ack==0" ;;
                2) display_filter="dns && dns.qry.name matches \"[0-9]{5,}|\.tk$|\.ru$|\.cn$\"" ;;
                3) display_filter="tcp.dstport > 1024 && tcp.dstport != 8080 && tcp.dstport != 8443 && tcp.dstport != 3306" ;;
                4) display_filter="icmp" ;;
                5) display_filter="ftp || telnet || http.authbasic" ;;
                *) echo -e "  ${RED}Opción no válida${RESET}"; pause; continue ;;
            esac

            echo -e "\n  ${DIM}Capturando 20s con filtro: $display_filter${RESET}\n"
            tshark -i "$iface" -a duration:20 -Y "$display_filter" 2>/dev/null | \
                head -30 | sed 's/^/  /'

            log_event "INFO" "Filtro sospechoso aplicado: $display_filter en $iface"
            pause ;;

        # ── GUI Wireshark ─────────────────────────────────────
        g)
            echo -e "\n  ${DIM}Capturas disponibles:${RESET}"
            ls -1 "$CAP_DIR"/*.pcap 2>/dev/null | sed 's/^/    /' || \
                echo -e "  ${DIM}  (ninguna — se abrirá Wireshark vacío)${RESET}"
            echo ""
            echo -ne "  Ruta .pcap (vacío = abrir Wireshark limpio): "; read -r gpcap

            if command -v wireshark &>/dev/null; then
                if [[ -f "$gpcap" ]]; then
                    wireshark "$gpcap" &>/dev/null &
                else
                    wireshark &>/dev/null &
                fi
                echo -e "  ${GREEN}✔ Wireshark abierto en segundo plano${RESET}"
            else
                echo -e "  ${RED}✘ Wireshark GUI no instalado${RESET}"
                echo -e "  ${DIM}  sudo apt install wireshark -y${RESET}"
            fi
            pause ;;

        0) return ;;
        *) echo -e "\n  ${RED}Opción no válida${RESET}"; sleep 1 ;;
        esac
    done
}

# ================================================================
#  MÓDULO 2 — NMAP
# ================================================================
module_nmap() {
    while true; do
        print_header
        echo -e "  ${BOLD}${WHITE}[ 2 ] NMAP — Reconocimiento y Auditoría de Red${RESET}\n"
        echo -e "  ${BOLD}a)${RESET}  Ping sweep — descubrir hosts en la red"
        echo -e "  ${BOLD}b)${RESET}  Escaneo de puertos básico"
        echo -e "  ${BOLD}c)${RESET}  Detección de versiones y SO (-sV -O)"
        echo -e "  ${BOLD}d)${RESET}  Escaneo de vulnerabilidades (--script vuln)"
        echo -e "  ${BOLD}e)${RESET}  Escaneo sigiloso SYN (-sS)"
        echo -e "  ${BOLD}f)${RESET}  Escaneo completo profesional"
        echo -e "  ${BOLD}g)${RESET}  Ver último reporte nmap"
        echo -e "  ${BOLD}0)${RESET}  Volver"
        echo ""
        echo -ne "  Opción: "; read -r opt

        # Objetivo
        local target
        if [[ "$opt" != "g" && "$opt" != "0" ]]; then
            echo -ne "\n  Objetivo (IP, rango o hostname) [192.168.1.0/24]: "
            read -r target
            target="${target:-192.168.1.0/24}"
        fi

        local nmap_out="$REPORT_DIR/nmap_$(date '+%Y%m%d_%H%M%S')"

        case "$opt" in

        # ── Ping sweep ────────────────────────────────────────
        a)
            print_header
            echo -e "  ${CYAN}━━ Ping Sweep: $target ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}\n"
            nmap -sn "$target" -oN "${nmap_out}_pingsweep.txt" 2>/dev/null | \
                grep -E "report|Host|latency" | sed 's/^/  /'
            echo -e "\n  ${GREEN}✔ Reporte: ${nmap_out}_pingsweep.txt${RESET}"
            log_event "INFO" "Ping sweep en $target"
            pause ;;

        # ── Puertos básico ────────────────────────────────────
        b)
            print_header
            echo -e "  ${CYAN}━━ Escaneo de Puertos: $target ━━━━━━━━━━━━━━━━━━━━━━${RESET}"
            echo -ne "  Puertos [1-1024]: "; read -r ports
            ports="${ports:-1-1024}"
            echo -e "\n  ${DIM}Ejecutando nmap -p $ports $target ...${RESET}\n"
            nmap -p "$ports" "$target" -oN "${nmap_out}_ports.txt" 2>/dev/null | \
                grep -E "open|closed|filtered|report|PORT|Nmap" | sed 's/^/  /'
            echo -e "\n  ${GREEN}✔ Reporte: ${nmap_out}_ports.txt${RESET}"
            log_event "INFO" "Escaneo de puertos $ports en $target"
            pause ;;

        # ── Versiones y SO ────────────────────────────────────
        c)
            print_header
            echo -e "  ${CYAN}━━ Detección Versiones y SO: $target ━━━━━━━━━━━━━━━━${RESET}\n"
            echo -e "  ${DIM}Ejecutando nmap -sV -O $target ...${RESET}\n"
            nmap -sV -O "$target" -oN "${nmap_out}_versions.txt" 2>/dev/null | \
                grep -E "open|OS|Service|report|PORT|Running|CPE" | sed 's/^/  /'
            echo -e "\n  ${GREEN}✔ Reporte: ${nmap_out}_versions.txt${RESET}"
            log_event "INFO" "Detección versiones/SO en $target"
            pause ;;

        # ── Scripts de vulnerabilidades ───────────────────────
        d)
            print_header
            echo -e "  ${CYAN}━━ Escaneo de Vulnerabilidades: $target ━━━━━━━━━━━━━${RESET}"
            echo -e "  ${YELLOW}  ⚠ Solo usar en sistemas propios o con autorización${RESET}\n"
            if confirm "¿Confirmas autorización sobre $target?"; then
                echo -e "  ${DIM}Ejecutando nmap --script vuln $target (puede tardar)...${RESET}\n"
                nmap --script vuln "$target" -oN "${nmap_out}_vuln.txt" 2>/dev/null | \
                    grep -E "VULNERABLE|open|CVE|PORT|script|report" | sed 's/^/  /'
                echo -e "\n  ${GREEN}✔ Reporte: ${nmap_out}_vuln.txt${RESET}"
                log_event "ALERTA" "Escaneo de vulnerabilidades en $target"
            fi
            pause ;;

        # ── SYN sigiloso ─────────────────────────────────────
        e)
            print_header
            echo -e "  ${CYAN}━━ Escaneo SYN Sigiloso: $target ━━━━━━━━━━━━━━━━━━━━${RESET}\n"
            echo -e "  ${DIM}Ejecutando nmap -sS -T2 $target (requiere root)...${RESET}\n"
            nmap -sS -T2 "$target" -oN "${nmap_out}_syn.txt" 2>/dev/null | \
                grep -E "open|PORT|report|Nmap" | sed 's/^/  /'
            echo -e "\n  ${GREEN}✔ Reporte: ${nmap_out}_syn.txt${RESET}"
            log_event "INFO" "Escaneo SYN sigiloso en $target"
            pause ;;

        # ── Escaneo completo profesional ──────────────────────
        f)
            print_header
            echo -e "  ${CYAN}━━ Escaneo Completo Profesional: $target ━━━━━━━━━━━━${RESET}"
            echo -e "  ${DIM}  nmap -sS -sV -O -A --script=default,vuln -p- $target${RESET}"
            echo -e "  ${YELLOW}  ⚠ Puede tardar varios minutos${RESET}\n"
            if confirm "¿Iniciar escaneo completo sobre $target?"; then
                nmap -sS -sV -O -A --script=default,vuln \
                    "$target" -oN "${nmap_out}_full.txt" \
                    -oX "${nmap_out}_full.xml" 2>/dev/null | \
                    tee /dev/tty | tail -5 | sed 's/^/  /'
                echo -e "\n  ${GREEN}✔ Reportes: ${nmap_out}_full.txt / .xml${RESET}"
                log_event "INFO" "Escaneo completo en $target"
            fi
            pause ;;

        # ── Ver último reporte ────────────────────────────────
        g)
            print_header
            echo -e "  ${CYAN}━━ Reportes Nmap Disponibles ━━━━━━━━━━━━━━━━━━━━━━━${RESET}\n"
            local last_report
            last_report=$(ls -t "$REPORT_DIR"/nmap_*.txt 2>/dev/null | head -1)
            if [[ -n "$last_report" ]]; then
                echo -e "  ${DIM}Mostrando: $last_report${RESET}\n"
                cat "$last_report" | sed 's/^/  /'
            else
                echo -e "  ${DIM}Sin reportes generados aún${RESET}"
            fi
            pause ;;

        0) return ;;
        *) echo -e "\n  ${RED}Opción no válida${RESET}"; sleep 1 ;;
        esac
    done
}

# ================================================================
#  MÓDULO 3 — SURICATA
# ================================================================
module_suricata() {
    while true; do
        print_header
        echo -e "  ${BOLD}${WHITE}[ 3 ] SURICATA — IDS/IPS en Tiempo Real${RESET}\n"

        # Estado del servicio
        local suri_running=false
        if systemctl is-active --quiet suricata 2>/dev/null || \
           pgrep -x suricata &>/dev/null; then
            suri_running=true
            echo -e "  Motor Suricata: $(status_badge "OK") corriendo"
        else
            echo -e "  Motor Suricata: $(status_badge "OFF") detenido"
        fi
        echo ""

        echo -e "  ${BOLD}a)${RESET}  Iniciar Suricata (IDS modo live)"
        echo -e "  ${BOLD}b)${RESET}  Detener Suricata"
        echo -e "  ${BOLD}c)${RESET}  Ver alertas en tiempo real (eve.json)"
        echo -e "  ${BOLD}d)${RESET}  Resumen de alertas recientes"
        echo -e "  ${BOLD}e)${RESET}  Top amenazas detectadas"
        echo -e "  ${BOLD}f)${RESET}  Analizar .pcap con Suricata"
        echo -e "  ${BOLD}g)${RESET}  Gestionar reglas"
        echo -e "  ${BOLD}h)${RESET}  Actualizar reglas (suricata-update)"
        echo -e "  ${BOLD}0)${RESET}  Volver"
        echo ""
        echo -ne "  Opción: "; read -r opt

        local iface
        iface=$(get_iface)
        local eve_log=""
        for f in /var/log/suricata/eve.json "$SURI_DIR/eve.json"; do
            [[ -f "$f" ]] && eve_log="$f" && break
        done

        case "$opt" in

        # ── Iniciar Suricata ──────────────────────────────────
        a)
            print_header
            echo -e "  ${CYAN}━━ Iniciar Suricata IDS ━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
            echo -ne "  Interfaz [${iface}]: "; read -r iface_in
            iface="${iface_in:-$iface}"
            echo ""

            if ! command -v suricata &>/dev/null; then
                echo -e "  ${RED}✘ Suricata no instalado${RESET}"
                echo -e "  ${DIM}  sudo apt install suricata -y${RESET}"
                pause; continue
            fi

            if pgrep -x suricata &>/dev/null; then
                echo -e "  ${YELLOW}⚠ Suricata ya está corriendo${RESET}"
                pause; continue
            fi

            # Intentar via systemd primero
            if systemctl list-units --type=service 2>/dev/null | grep -q suricata; then
                sudo systemctl start suricata
                sleep 2
                if systemctl is-active --quiet suricata; then
                    echo -e "  ${GREEN}✔ Suricata iniciado via systemd en $iface${RESET}"
                    log_event "INFO" "Suricata iniciado via systemd"
                else
                    echo -e "  ${YELLOW}⚠ Iniciando en modo manual...${RESET}"
                    sudo suricata -D -i "$iface" \
                        -l "$SURI_DIR" \
                        --pidfile "$SURI_DIR/suricata.pid" 2>/dev/null
                    echo -e "  ${GREEN}✔ Suricata en segundo plano en $iface${RESET}"
                    log_event "INFO" "Suricata iniciado manualmente en $iface"
                fi
            else
                sudo suricata -D -i "$iface" \
                    -l "$SURI_DIR" \
                    --pidfile "$SURI_DIR/suricata.pid" 2>/dev/null
                echo -e "  ${GREEN}✔ Suricata en segundo plano en $iface${RESET}"
                log_event "INFO" "Suricata iniciado manualmente en $iface"
            fi
            echo -e "  ${DIM}  Logs → /var/log/suricata/ o $SURI_DIR/${RESET}"
            pause ;;

        # ── Detener Suricata ──────────────────────────────────
        b)
            if pgrep -x suricata &>/dev/null; then
                sudo systemctl stop suricata 2>/dev/null || sudo pkill suricata
                echo -e "  ${GREEN}✔ Suricata detenido${RESET}"
                log_event "INFO" "Suricata detenido"
            else
                echo -e "  ${YELLOW}⚠ Suricata no está corriendo${RESET}"
            fi
            pause ;;

        # ── Alertas en tiempo real ────────────────────────────
        c)
            print_header
            echo -e "  ${CYAN}━━ Alertas Suricata en Tiempo Real ━━━━━━━━━━━━━━━━━━${RESET}"
            echo -e "  ${DIM}Ctrl+C para detener${RESET}\n"

            if [[ -z "$eve_log" ]]; then
                echo -e "  ${YELLOW}⚠ No se encontró eve.json — ¿Suricata está corriendo?${RESET}"
                echo -e "  ${DIM}  Rutas buscadas: /var/log/suricata/eve.json, $SURI_DIR/eve.json${RESET}"
                pause; continue
            fi

            trap 'echo -e "\n  ${DIM}Monitoreo detenido.${RESET}"' INT
            tail -f "$eve_log" 2>/dev/null | while IFS= read -r line; do
                # Solo mostrar eventos de tipo alert
                if echo "$line" | grep -q '"event_type":"alert"'; then
                    local ts sig src dst proto sev
                    ts=$(echo "$line"    | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('timestamp','')[:19])" 2>/dev/null)
                    sig=$(echo "$line"   | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('alert',{}).get('signature','?'))" 2>/dev/null)
                    src=$(echo "$line"   | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('src_ip','?'))" 2>/dev/null)
                    dst=$(echo "$line"   | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('dest_ip','?'))" 2>/dev/null)
                    proto=$(echo "$line" | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('proto','?'))" 2>/dev/null)
                    sev=$(echo "$line"   | python3 -c "import sys,json; d=json.load(sys.stdin); print(d.get('alert',{}).get('severity','?'))" 2>/dev/null)

                    local color="$YELLOW"
                    [[ "$sev" == "1" ]] && color="$RED"
                    [[ "$sev" == "3" ]] && color="$DIM"

                    echo -e "  ${color}[${ts}] [Sev:${sev}] ${src} → ${dst} (${proto})${RESET}"
                    echo -e "  ${DIM}  ↳ ${sig}${RESET}"
                fi
            done
            trap - INT
            pause ;;

        # ── Resumen de alertas ────────────────────────────────
        d)
            print_header
            echo -e "  ${CYAN}━━ Resumen de Alertas Recientes ━━━━━━━━━━━━━━━━━━━━━${RESET}\n"

            if [[ -z "$eve_log" ]]; then
                echo -e "  ${YELLOW}⚠ eve.json no encontrado${RESET}"; pause; continue
            fi

            local total_alerts
            total_alerts=$(grep -c '"event_type":"alert"' "$eve_log" 2>/dev/null || echo 0)
            echo -e "  Total de alertas registradas: ${YELLOW}$total_alerts${RESET}\n"

            echo -e "  ${DIM}Últimas 15 alertas:${RESET}"
            grep '"event_type":"alert"' "$eve_log" 2>/dev/null | tail -15 | \
            python3 -c "
import sys, json
for line in sys.stdin:
    try:
        d = json.loads(line)
        ts  = d.get('timestamp','')[:19]
        sig = d.get('alert',{}).get('signature','?')[:55]
        src = d.get('src_ip','?')
        dst = d.get('dest_ip','?')
        sev = d.get('alert',{}).get('severity','?')
        print(f'  [{ts}] Sev:{sev}  {src} → {dst}')
        print(f'    ↳ {sig}')
    except: pass
" 2>/dev/null || echo -e "  ${DIM}  (sin alertas o Python3 no disponible)${RESET}"

            log_event "INFO" "Resumen de alertas Suricata consultado"
            pause ;;

        # ── Top amenazas ──────────────────────────────────────
        e)
            print_header
            echo -e "  ${CYAN}━━ Top Amenazas Detectadas ━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}\n"

            if [[ -z "$eve_log" ]]; then
                echo -e "  ${YELLOW}⚠ eve.json no encontrado${RESET}"; pause; continue
            fi

            echo -e "  ${DIM}Top 10 firmas más frecuentes:${RESET}\n"
            grep '"event_type":"alert"' "$eve_log" 2>/dev/null | \
            python3 -c "
import sys, json, collections
sigs = []
for line in sys.stdin:
    try:
        d = json.loads(line)
        sigs.append(d.get('alert',{}).get('signature','?'))
    except: pass
counter = collections.Counter(sigs).most_common(10)
for i,(sig,cnt) in enumerate(counter,1):
    print(f'  {i:2}. {cnt:5}x  {sig[:58]}')
" 2>/dev/null || echo -e "  ${DIM}  (sin datos)${RESET}"

            echo -e "\n  ${DIM}Top 10 IPs origen de alertas:${RESET}\n"
            grep '"event_type":"alert"' "$eve_log" 2>/dev/null | \
            python3 -c "
import sys, json, collections
ips = []
for line in sys.stdin:
    try:
        d = json.loads(line)
        ips.append(d.get('src_ip','?'))
    except: pass
for i,(ip,cnt) in enumerate(collections.Counter(ips).most_common(10),1):
    print(f'  {i:2}. {cnt:5} alertas  ←  {ip}')
" 2>/dev/null || echo -e "  ${DIM}  (sin datos)${RESET}"

            log_event "INFO" "Top amenazas Suricata consultado"
            pause ;;

        # ── Analizar pcap ─────────────────────────────────────
        f)
            print_header
            echo -e "  ${CYAN}━━ Analizar .pcap con Suricata ━━━━━━━━━━━━━━━━━━━━━${RESET}"
            echo -e "  ${DIM}Capturas disponibles:${RESET}"
            ls -1 "$CAP_DIR"/*.pcap 2>/dev/null | sed 's/^/    /' || \
                echo -e "    ${DIM}(ninguna)${RESET}"
            echo ""
            echo -ne "  Ruta del .pcap: "; read -r pcap_in
            [[ ! -f "$pcap_in" ]] && echo -e "  ${RED}Archivo no encontrado${RESET}" && pause && continue

            local suri_pcap_out="$SURI_DIR/pcap_analysis_$(date '+%Y%m%d_%H%M%S')"
            mkdir -p "$suri_pcap_out"
            echo -e "\n  ${DIM}Analizando $pcap_in con Suricata...${RESET}\n"
            sudo suricata -r "$pcap_in" -l "$suri_pcap_out" -q 2>/dev/null
            echo -e "  ${GREEN}✔ Análisis completo → $suri_pcap_out${RESET}"

            local alert_count
            alert_count=$(grep -c '"event_type":"alert"' "$suri_pcap_out/eve.json" 2>/dev/null || echo 0)
            echo -e "  Alertas encontradas: ${YELLOW}$alert_count${RESET}"

            if [[ "$alert_count" -gt 0 ]]; then
                echo -e "\n  ${DIM}Top alertas:${RESET}"
                grep '"event_type":"alert"' "$suri_pcap_out/eve.json" 2>/dev/null | \
                python3 -c "
import sys, json, collections
sigs=[]
for l in sys.stdin:
    try: sigs.append(json.loads(l).get('alert',{}).get('signature','?'))
    except: pass
for sig,cnt in collections.Counter(sigs).most_common(5):
    print(f'  {cnt:4}x  {sig[:60]}')
" 2>/dev/null
            fi
            log_event "INFO" "Análisis pcap con Suricata: $pcap_in"
            pause ;;

        # ── Gestionar reglas ──────────────────────────────────
        g)
            print_header
            echo -e "  ${CYAN}━━ Gestión de Reglas Suricata ━━━━━━━━━━━━━━━━━━━━━━${RESET}\n"
            local rules_dirs=("/etc/suricata/rules" "/var/lib/suricata/rules" "$RULES_DIR")
            local found_rules=false
            for rd in "${rules_dirs[@]}"; do
                if [[ -d "$rd" ]]; then
                    found_rules=true
                    echo -e "  ${DIM}Directorio: $rd${RESET}"
                    ls "$rd"/*.rules 2>/dev/null | while read -r rf; do
                        local cnt
                        cnt=$(grep -c "^alert" "$rf" 2>/dev/null || echo 0)
                        printf "  %-45s %5s reglas\n" "$(basename "$rf")" "$cnt"
                    done
                    echo ""
                fi
            done
            $found_rules || echo -e "  ${DIM}No se encontraron directorios de reglas${RESET}"

            echo -e "  ${DIM}Para agregar reglas propias, coloca archivos .rules en:${RESET}"
            echo -e "  ${CYAN}  $RULES_DIR${RESET}"
            pause ;;

        # ── Actualizar reglas ─────────────────────────────────
        h)
            print_header
            echo -e "  ${CYAN}━━ Actualizar Reglas con suricata-update ━━━━━━━━━━━━${RESET}\n"
            if command -v suricata-update &>/dev/null; then
                if confirm "¿Actualizar reglas ahora? (requiere internet)"; then
                    echo ""
                    sudo suricata-update 2>&1 | tail -20 | sed 's/^/  /'
                    echo -e "\n  ${GREEN}✔ Reglas actualizadas${RESET}"
                    log_event "INFO" "Reglas Suricata actualizadas"
                fi
            else
                echo -e "  ${YELLOW}⚠ suricata-update no disponible${RESET}"
                echo -e "  ${DIM}  sudo apt install suricata-update -y${RESET}"
            fi
            pause ;;

        0) return ;;
        *) echo -e "\n  ${RED}Opción no válida${RESET}"; sleep 1 ;;
        esac
    done
}

# ================================================================
#  MÓDULO 4 — CORRELACIÓN: LAS 3 HERRAMIENTAS JUNTAS
# ================================================================
module_correlation() {
    print_header
    echo -e "  ${BOLD}${WHITE}[ 4 ] CORRELACIÓN — Wireshark + Nmap + Suricata${RESET}\n"
    echo -e "  ${DIM}Flujo de investigación integrado${RESET}\n"

    echo -ne "  Objetivo a investigar (IP o red): "; read -r target
    [[ -z "$target" ]] && echo -e "  ${RED}Objetivo requerido${RESET}" && pause && return

    local iface
    iface=$(get_iface)
    local session_dir="$REPORT_DIR/correlacion_$(date '+%Y%m%d_%H%M%S')"
    mkdir -p "$session_dir"

    echo -e "\n  ${CYAN}━━ PASO 1: Reconocimiento con Nmap ━━━━━━━━━━━━━━━━━━━${RESET}\n"
    echo -e "  ${DIM}nmap -sS -sV --open $target${RESET}\n"
    nmap -sS -sV --open "$target" -oN "$session_dir/nmap.txt" 2>/dev/null | \
        grep -E "open|PORT|report|Host" | head -20 | sed 's/^/  /'

    echo -e "\n  ${CYAN}━━ PASO 2: Captura de Tráfico con tshark (30s) ━━━━━━━${RESET}\n"
    echo -e "  ${DIM}Capturando tráfico hacia/desde $target...${RESET}\n"
    local pcap="$session_dir/traffic.pcap"
    tshark -i "$iface" -a duration:30 \
        -f "host $target" \
        -w "$pcap" 2>/dev/null
    echo -e "  ${GREEN}✔ Captura: $pcap${RESET}"

    # Análisis del pcap
    echo -e "\n  ${DIM}Protocolos detectados:${RESET}"
    tshark -r "$pcap" -q -z io,phs 2>/dev/null | grep -v "^=" | head -15 | sed 's/^/  /'

    echo -e "\n  ${CYAN}━━ PASO 3: Análisis Suricata sobre captura ━━━━━━━━━━━${RESET}\n"
    if command -v suricata &>/dev/null; then
        local suri_out="$session_dir/suricata"
        mkdir -p "$suri_out"
        sudo suricata -r "$pcap" -l "$suri_out" -q 2>/dev/null
        local alerts
        alerts=$(grep -c '"event_type":"alert"' "$suri_out/eve.json" 2>/dev/null || echo 0)
        echo -e "  Alertas Suricata sobre tráfico capturado: ${YELLOW}$alerts${RESET}"

        if [[ "$alerts" -gt 0 ]]; then
            grep '"event_type":"alert"' "$suri_out/eve.json" 2>/dev/null | \
            python3 -c "
import sys, json
for line in sys.stdin:
    try:
        d = json.loads(line)
        sig = d.get('alert',{}).get('signature','?')[:60]
        sev = d.get('alert',{}).get('severity','?')
        src = d.get('src_ip','?')
        print(f'  [Sev:{sev}] {src} → {sig}')
    except: pass
" 2>/dev/null | head -10
        fi
    else
        echo -e "  ${DIM}  Suricata no instalado — omitiendo análisis IDS${RESET}"
    fi

    echo -e "\n  ${CYAN}━━ RESUMEN DE LA SESIÓN ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}\n"
    echo -e "  Objetivo analizado:  ${WHITE}$target${RESET}"
    echo -e "  Directorio sesión:   ${WHITE}$session_dir${RESET}"
    echo -e "  Archivos generados:"
    ls "$session_dir" -1 2>/dev/null | sed 's/^/    • /'

    log_event "INFO" "Correlación completa ejecutada sobre $target → $session_dir"
    pause
}

# ================================================================
#  MÓDULO 5 — REPORTES
# ================================================================
module_reports() {
    print_header
    echo -e "  ${BOLD}${WHITE}[ 5 ] REPORTES Y EVIDENCIAS${RESET}\n"

    echo -e "  ${CYAN}━━ Capturas Wireshark ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    ls -lh "$CAP_DIR"/*.pcap 2>/dev/null | awk '{printf "  %-40s %s\n", $9, $5}' || \
        echo -e "  ${DIM}  (ninguna)${RESET}"

    echo -e "\n  ${CYAN}━━ Reportes Nmap ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    ls -lh "$REPORT_DIR"/nmap_*.txt 2>/dev/null | awk '{printf "  %-50s %s\n", $9, $5}' || \
        echo -e "  ${DIM}  (ninguno)${RESET}"

    echo -e "\n  ${CYAN}━━ Sesiones de Correlación ━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    ls -d "$REPORT_DIR"/correlacion_* 2>/dev/null | sed 's/^/  /' || \
        echo -e "  ${DIM}  (ninguna)${RESET}"

    echo -e "\n  ${CYAN}━━ Log de Eventos SOC ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
    tail -12 "$LOG_DIR/soc_events.log" 2>/dev/null | sed 's/^/  /' || \
        echo -e "  ${DIM}  (vacío)${RESET}"

    echo ""
    if confirm "¿Generar reporte ejecutivo consolidado?"; then
        local exec_report="$REPORT_DIR/ejecutivo_$(date '+%Y%m%d_%H%M%S').txt"
        {
            echo "╔══════════════════════════════════════════════════════════════╗"
            echo "║         REPORTE EJECUTIVO SOC — $(date '+%Y-%m-%d %H:%M')          ║"
            echo "╚══════════════════════════════════════════════════════════════╝"
            echo ""
            echo "Host: $(hostname) | IP: $(hostname -I | awk '{print $1}') | Analista: $(whoami)"
            echo ""
            echo "══ CAPTURAS WIRESHARK ══════════════════════════════════════════"
            ls -lh "$CAP_DIR"/*.pcap 2>/dev/null || echo "(ninguna)"
            echo ""
            echo "══ ESCANEOS NMAP ═══════════════════════════════════════════════"
            ls -lh "$REPORT_DIR"/nmap_*.txt 2>/dev/null || echo "(ninguno)"
            echo ""
            echo "══ EVENTOS SOC ═════════════════════════════════════════════════"
            cat "$LOG_DIR/soc_events.log" 2>/dev/null || echo "(sin eventos)"
        } > "$exec_report"
        echo -e "\n  ${GREEN}✔ Reporte ejecutivo: $exec_report${RESET}"
        log_event "INFO" "Reporte ejecutivo generado: $exec_report"
    fi
    pause
}

# ================================================================
#  MENÚ PRINCIPAL
# ================================================================
main_menu() {
    while true; do
        print_header
        echo -e "  ${BOLD}${WHITE}MENÚ PRINCIPAL${RESET}\n"

        # Estado de herramientas
        local w_st n_st s_st
        command -v tshark   &>/dev/null && w_st="${GREEN}✔${RESET}" || w_st="${RED}✘${RESET}"
        command -v nmap     &>/dev/null && n_st="${GREEN}✔${RESET}" || n_st="${RED}✘${RESET}"
        command -v suricata &>/dev/null && s_st="${GREEN}✔${RESET}" || s_st="${RED}✘${RESET}"

        echo -e "  Herramientas:  ${w_st} Wireshark/tshark   ${n_st} Nmap   ${s_st} Suricata"
        echo ""

        local suri_estado
        if pgrep -x suricata &>/dev/null; then
            suri_estado="${GREEN}● corriendo${RESET}"
        else
            suri_estado="${DIM}○ detenido${RESET}"
        fi

        echo -e "  ${CYAN}┌─ Herramientas ──────────────────────────────────────┐${RESET}"
        echo -e "  ${CYAN}│${RESET}  ${BOLD}1${RESET}  Wireshark / tshark"
        echo -e "  ${CYAN}│${RESET}  ${BOLD}2${RESET}  Nmap"
        echo -e "  ${CYAN}│${RESET}  ${BOLD}3${RESET}  Suricata IDS/IPS  $suri_estado"
        echo -e "  ${CYAN}└─────────────────────────────────────────────────────┘${RESET}"
        echo ""
        echo -e "  ${MAGENTA}┌─ Análisis Integrado ────────────────────────────────┐${RESET}"
        echo -e "  ${MAGENTA}│${RESET}  ${BOLD}4${RESET}  Correlación: las 3 herramientas juntas"
        echo -e "  ${MAGENTA}│${RESET}  ${BOLD}5${RESET}  Reportes y evidencias"
        echo -e "  ${MAGENTA}└─────────────────────────────────────────────────────┘${RESET}"
        echo ""
        echo -e "  ${DIM}  0  Salir${RESET}"
        echo ""
        print_line "─"

        local cpu mem conn
        cpu=$(top -bn1 | grep "Cpu(s)" | awk '{printf "%.0f", 100-$8}' 2>/dev/null || echo "?")
        mem=$(free | awk '/^Mem/{printf "%.0f", ($3/$2)*100}')
        conn=$(ss -tn 2>/dev/null | grep -c ESTAB || echo "0")
        echo -e "  ${DIM}CPU: ${cpu}%  RAM: ${mem}%  Conexiones: ${conn}  Iface: $(get_iface)${RESET}"
        echo ""
        echo -ne "  ${BOLD}${WHITE}» Opción: ${RESET}"
        read -r choice

        case "$choice" in
            1) module_wireshark ;;
            2) module_nmap ;;
            3) module_suricata ;;
            4) module_correlation ;;
            5) module_reports ;;
            0)
                clear_screen
                echo -e "\n  ${CYAN}SOC cerrado. $(date)${RESET}\n"
                log_event "INFO" "SOC cerrado por $(whoami)"
                exit 0 ;;
            *)
                echo -e "\n  ${RED}Opción no válida${RESET}"
                sleep 1 ;;
        esac
    done
}

# ── Arranque ─────────────────────────────────────────────────
mkdir -p "$LOG_DIR" "$REPORT_DIR" "$CAP_DIR" "$RULES_DIR" "$SURI_DIR"
log_event "INFO" "SOC iniciado por $(whoami)"
check_tools
main_menu
