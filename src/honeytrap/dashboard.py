
import threading
import time

from honeytrap.server import TCPServer

AMBER = "\033[38;5;220m"
ORANGE = "\033[38;5;208m"
YELLOW = "\033[38;5;226m"
GREEN = "\033[38;5;82m"
WHITE = "\033[97m"
GRAY = "\033[90m"
RESET = "\033[0m"
BOLD = "\033[1m"

DYNAMIC_LINE_NUMBERS = (
    21, 22, 23,
    27, 28, 29, 30, 31, 32,
    36, 37, 38, 39, 40, 41,
)


def _render_dynamic_lines(snapshot: dict) -> list[str]:
    stats = snapshot["stats"]
    sessions = snapshot["sessions"]
    events = snapshot["events"]

    lines = [
        f"  {WHITE}Total connections    : {AMBER}{stats['total_connections']}{RESET}",
        f"  {WHITE}Active connections   : {GREEN}{stats['active_connections']}{RESET}",
        (
            f"  {WHITE}Rejected connections : "
            f"{ORANGE}{stats['rejected_connections']}{RESET}"
        ),
    ]

    session_lines = []

    for session in sessions[-6:]:
        status = (
            f"{GREEN}ACTIVE{RESET}"
            if session["is_active"]
            else f"{GRAY}CLOSED{RESET}"
        )
        address = f"{session['client_ip']}:{session['client_port']}"
        session_lines.append(
            f"  {status}  {WHITE}{address:<24}{RESET} "
            f"{GRAY}{session['session_id'][:8]}{RESET}"
        )

    if not session_lines:
        session_lines.append(f"  {GRAY}No sessions recorded yet.{RESET}")

    lines.extend(session_lines[:6])
    lines.extend([""] * (6 - len(session_lines)))

    event_lines = []

    for event in events[-6:]:
        event_lines.append(
            f"  {AMBER}{event.get('event_type', 'Unknown'):<24}{RESET}"
            f" {GRAY}{event.get('timestamp', '')}{RESET}"
        )

    if not event_lines:
        event_lines.append(
            f"  {GRAY}Waiting for incoming connections...{RESET}"
        )

    lines.extend(event_lines[:6])
    lines.extend([""] * (6 - len(event_lines)))

    return lines


def render_dashboard(snapshot: dict, host: str, port: int) -> str:
    dynamic_lines = _render_dynamic_lines(snapshot)

    lines = [
        f"{AMBER}{BOLD}",
        "  ██╗  ██╗ ██████╗ ███╗   ██╗███████╗██╗   ██╗████████╗██████╗  █████╗ "
        "██████╗ ",
        "  ██║  ██║██╔═══██╗████╗  ██║██╔════╝╚██╗ ██╔╝╚══██╔══╝██╔══██╗██╔══██╗"
        "██╔══██╗",
        "  ███████║██║   ██║██╔██╗ ██║█████╗   ╚████╔╝    ██║   ██████╔╝███████║"
        "██████╔╝",
        "  ██╔══██║██║   ██║██║╚██╗██║██╔══╝    ╚██╔╝     ██║   ██╔══██╗██╔══██║"
        "██╔═══╝ ",
        "  ██║  ██║╚██████╔╝██║ ╚████║███████╗   ██║      ██║   ██║  ██║██║  ██║"
        "██║     ",
        "  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝      ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝"
        "╚═╝     ",
        f"{RESET}",
        f"       {WHITE}DECEPTIVE. DEFENSIVE. RELIABLE.{RESET}",
        f"       {YELLOW}A Realistic Honeypot for Cybersecurity{RESET}",
        "",
        f"{AMBER}{'━' * 76}{RESET}",
        f"{GREEN}[+]{RESET} HoneyTrap v0.1.0",
        f"{GREEN}[+]{RESET} Status       : {GREEN}READY{RESET}",
        f"{GREEN}[+]{RESET} Host         : {WHITE}{host}:{port}{RESET}",
        f"{GREEN}[+]{RESET} Mode         : {WHITE}Defensive Honeypot{RESET}",
        "",
        f"{AMBER}{'━' * 76}{RESET}",
        f"{YELLOW}{BOLD} CONNECTION STATISTICS{RESET}",
        f"{GRAY}{'─' * 76}{RESET}",
    ]

    lines.extend(dynamic_lines[:3])

    lines.extend([
        "",
        f"{YELLOW}{BOLD} RECENT SESSIONS{RESET}",
        f"{GRAY}{'─' * 76}{RESET}",
    ])

    lines.extend(dynamic_lines[3:9])

    lines.extend([
        "",
        f"{YELLOW}{BOLD} RECENT EVENTS{RESET}",
        f"{GRAY}{'─' * 76}{RESET}",
    ])

    lines.extend(dynamic_lines[9:15])

    lines.extend([
        "",
        f"{AMBER}{'━' * 76}{RESET}",
        f"{YELLOW}  >{RESET} Let the attacker fall into the trap...",
        (
            f"{GRAY}  Refresh: 1 second"
            f"                         Press CTRL+C to stop{RESET}"
        ),
    ])

    return "\n".join(lines)


def run_dashboard(server: TCPServer) -> None:
    server_thread = threading.Thread(
        target=server.start,
        daemon=True,
    )
    server_thread.start()

    try:
        while not server.running and server_thread.is_alive():
            time.sleep(0.05)

        if server_thread.is_alive():
            snapshot = server.snapshot_live_state()

            print("\033[2J\033[H", end="")
            print(
                render_dashboard(snapshot, server.host, server.port),
                flush=True,
            )

        while server_thread.is_alive():
            time.sleep(1)

            if not server_thread.is_alive():
                break

            snapshot = server.snapshot_live_state()
            dynamic_lines = _render_dynamic_lines(snapshot)

            for row, line in zip(
                DYNAMIC_LINE_NUMBERS,
                dynamic_lines,
                strict=True,
            ):
                print(f"\033[{row};1H\033[2K{line}", end="")

            print("\033[45;1H", end="", flush=True)

    except KeyboardInterrupt:
        pass

    finally:
        server.stop()
        server_thread.join(timeout=3)
        print(RESET)
