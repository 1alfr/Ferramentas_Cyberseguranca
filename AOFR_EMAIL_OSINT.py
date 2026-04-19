#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
║         Atitude  ·  Orientação  ·  Força  ·  Resultado               ║
║          Autor: Alfredo Ociola Francisco Romano                       ║
╚══════════════════════════════════════════════════════════════════════╝

  MÓDULO 8 — EMAIL OSINT
  Ficheiro: AOFR_EMAIL_OSINT.py
  Versão: 1.0.0

  FERRAMENTAS:
  ├─ Ferramenta 1 │ Validação de formato e sintaxe de email
  ├─ Ferramenta 2 │ Investigação de domínio (MX, SPF, DKIM, DMARC)
  ├─ Ferramenta 3 │ Verificação SMTP (existência da caixa de correio)
  ├─ Ferramenta 4 │ Enumeração de emails por domínio (padrões comuns)
  └─ Ferramenta 5 │ Gerador de relatório de investigação de email

  Dependências │ Biblioteca padrão Python 3.8+
"""

import re
import socket
import smtplib
import dns.resolver if False else None
import urllib.request
import urllib.parse
import ssl
import json
import sys
import time
from datetime import datetime

# ══════════════════════════════════════════════════════════════════════
# CONFIGURAÇÃO
# ══════════════════════════════════════════════════════════════════════

TIMEOUT = 10
VERSION = "1.0.0"

class Cor:
    VERDE    = "\033[92m"
    VERMELHO = "\033[91m"
    AMARELO  = "\033[93m"
    AZUL     = "\033[94m"
    CIANO    = "\033[96m"
    MAGENTA  = "\033[95m"
    BRANCO   = "\033[97m"
    RESET    = "\033[0m"
    BOLD     = "\033[1m"

# Domínios de email descartável conhecidos
DOMINIOS_DESCARTAVEIS = [
    "mailinator.com", "guerrillamail.com", "tempmail.com", "10minutemail.com",
    "throwaway.email", "yopmail.com", "fakeinbox.com", "trashmail.com",
    "maildrop.cc", "sharklasers.com", "guerrillamailblock.com", "grr.la",
    "guerrillamail.info", "guerrillamail.biz", "guerrillamail.de",
    "spam4.me", "dispostable.com", "mintemail.com", "spamgourmet.com",
    "getairmail.com", "filzmail.com", "discard.email", "spamfree24.org",
    "mailnull.com", "spamgob.com", "spamspot.com", "spamthisplease.com",
]

# Provedores de email conhecidos
PROVEDORES_CONHECIDOS = {
    "gmail.com":     "Google Gmail",
    "yahoo.com":     "Yahoo Mail",
    "hotmail.com":   "Microsoft Hotmail",
    "outlook.com":   "Microsoft Outlook",
    "live.com":      "Microsoft Live",
    "icloud.com":    "Apple iCloud",
    "protonmail.com":"ProtonMail (encriptado)",
    "proton.me":     "ProtonMail (encriptado)",
    "tutanota.com":  "Tutanota (encriptado)",
    "zoho.com":      "Zoho Mail",
    "aol.com":       "AOL Mail",
    "yandex.com":    "Yandex Mail",
    "mail.com":      "Mail.com",
    "gmx.com":       "GMX Mail",
}

# Padrões de username comuns para enumeração
PADROES_USERNAME = [
    "{nome}",
    "{sobrenome}",
    "{nome}.{sobrenome}",
    "{sobrenome}.{nome}",
    "{nome}{sobrenome}",
    "{sobrenome}{nome}",
    "{nome[0]}{sobrenome}",
    "{nome}{sobrenome[0]}",
    "{nome[0]}.{sobrenome}",
    "{nome}-{sobrenome}",
    "{sobrenome}-{nome}",
    "{nome}_{sobrenome}",
    "{nome[0]}{sobrenome[0]}",
    "admin",
    "info",
    "contact",
    "support",
    "hello",
    "mail",
    "dev",
    "noreply",
    "no-reply",
    "webmaster",
    "postmaster",
    "abuse",
    "security",
    "helpdesk",
]

def banner():
    print(f"""
{Cor.CIANO}{Cor.BOLD}
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
╚══════════════════════════════════════════════════════════════════════╝
{Cor.RESET}
{Cor.AMARELO}  MÓDULO 8 — EMAIL OSINT | Versão {VERSION}
  Uso exclusivo em ambientes autorizados
{Cor.RESET}""")

def separador(titulo=""):
    linha = "═" * 70
    if titulo:
        print(f"\n{Cor.CIANO}{linha}{Cor.RESET}")
        print(f"{Cor.BOLD}{Cor.AMARELO}  {titulo}{Cor.RESET}")
        print(f"{Cor.CIANO}{linha}{Cor.RESET}")
    else:
        print(f"{Cor.CIANO}{linha}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 1 — VALIDAÇÃO DE EMAIL
# ══════════════════════════════════════════════════════════════════════

def validar_email():
    separador("FERRAMENTA 1 — VALIDAÇÃO DE FORMATO E SINTAXE")

    email = input(f"\n{Cor.AMARELO}  [?] Email a validar: {Cor.RESET}").strip()
    if not email:
        print(f"{Cor.VERMELHO}  [!] Email inválido.{Cor.RESET}")
        return None

    print(f"\n{Cor.CIANO}  [*] Analisando: {email}{Cor.RESET}\n")

    resultado = {
        "email": email,
        "valido": False,
        "username": "",
        "dominio": "",
        "provedor": "Desconhecido",
        "descartavel": False,
        "problemas": []
    }

    # Validação de formato básico
    padrao_basico = r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
    if not re.match(padrao_basico, email):
        resultado["problemas"].append("Formato inválido")
        print(f"  {Cor.VERMELHO}  ✗ Formato inválido{Cor.RESET}")
        return resultado

    partes = email.split("@")
    username_part = partes[0]
    dominio = partes[1].lower()
    resultado["username"] = username_part
    resultado["dominio"] = dominio

    # Verificações detalhadas
    checks = []

    # Check 1: Comprimento
    if len(email) > 254:
        resultado["problemas"].append("Email demasiado longo (>254 chars)")
        checks.append(("Comprimento total", False, f"{len(email)} chars (máx 254)"))
    else:
        checks.append(("Comprimento total", True, f"{len(email)} chars ✓"))

    # Check 2: Username
    if len(username_part) > 64:
        resultado["problemas"].append("Username demasiado longo")
        checks.append(("Username", False, f"{username_part} (demasiado longo)"))
    elif re.search(r'\.\.', username_part):
        resultado["problemas"].append("Username com pontos consecutivos")
        checks.append(("Username", False, "Pontos consecutivos detectados"))
    elif username_part.startswith(".") or username_part.endswith("."):
        resultado["problemas"].append("Username começa/termina com ponto")
        checks.append(("Username", False, "Começa ou termina com ponto"))
    else:
        checks.append(("Username", True, f"{username_part} ✓"))

    # Check 3: Domínio
    if re.search(r'\.\.', dominio):
        resultado["problemas"].append("Domínio com pontos consecutivos")
        checks.append(("Domínio", False, "Pontos consecutivos no domínio"))
    else:
        checks.append(("Domínio", True, f"{dominio} ✓"))

    # Check 4: Provedor
    if dominio in PROVEDORES_CONHECIDOS:
        resultado["provedor"] = PROVEDORES_CONHECIDOS[dominio]
        checks.append(("Provedor", True, PROVEDORES_CONHECIDOS[dominio]))
    else:
        checks.append(("Provedor", None, "Domínio personalizado ou desconhecido"))

    # Check 5: Email descartável
    if dominio in DOMINIOS_DESCARTAVEIS:
        resultado["descartavel"] = True
        resultado["problemas"].append("Email descartável/temporário")
        checks.append(("Descartável", False, "⚠️ Email descartável detectado!"))
    else:
        checks.append(("Descartável", True, "Não é email descartável ✓"))

    # Check 6: Caracteres suspeitos
    if re.search(r'[<>()[\]\\,;:\s"]', username_part):
        resultado["problemas"].append("Caracteres especiais suspeitos")
        checks.append(("Caracteres", False, "Caracteres especiais suspeitos"))
    else:
        checks.append(("Caracteres", True, "Nenhum caracter suspeito ✓"))

    # Exibir resultados
    print(f"  {'─'*60}")
    for nome_check, estado, msg in checks:
        if estado is True:
            icone = f"{Cor.VERDE}  ✓{Cor.RESET}"
        elif estado is False:
            icone = f"{Cor.VERMELHO}  ✗{Cor.RESET}"
        else:
            icone = f"{Cor.AMARELO}  ?{Cor.RESET}"
        print(f"  {icone} {Cor.BOLD}{nome_check:<20}{Cor.RESET}: {msg}")

    if not resultado["problemas"]:
        resultado["valido"] = True
        print(f"\n  {Cor.VERDE}{Cor.BOLD}  ✅ EMAIL VÁLIDO{Cor.RESET}")
    else:
        print(f"\n  {Cor.VERMELHO}{Cor.BOLD}  ❌ PROBLEMAS ENCONTRADOS:{Cor.RESET}")
        for p in resultado["problemas"]:
            print(f"  {Cor.VERMELHO}    → {p}{Cor.RESET}")

    return resultado

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 2 — INVESTIGAÇÃO DE DOMÍNIO
# ══════════════════════════════════════════════════════════════════════

def investigar_dominio():
    separador("FERRAMENTA 2 — INVESTIGAÇÃO DE DOMÍNIO (MX, SPF, DKIM, DMARC)")

    entrada = input(f"\n{Cor.AMARELO}  [?] Email ou domínio: {Cor.RESET}").strip()
    if "@" in entrada:
        dominio = entrada.split("@")[1].lower()
    else:
        dominio = entrada.lower()

    print(f"\n{Cor.CIANO}  [*] Investigando domínio: {dominio}{Cor.RESET}\n")

    # MX Records via socket DNS
    def consulta_dns_raw(dominio, tipo="MX"):
        """Consulta DNS usando socket raw"""
        try:
            if tipo == "MX":
                import subprocess
                resultado_cmd = None
                try:
                    import subprocess
                    if sys.platform == "win32":
                        cmd = ["nslookup", "-type=MX", dominio]
                    else:
                        cmd = ["dig", "+short", "MX", dominio]
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                    return proc.stdout.strip()
                except:
                    pass

            # Fallback: socket TCP para DNS
            return socket.getaddrinfo(dominio, None)
        except Exception as e:
            return str(e)

    # Verificar resolução do domínio
    print(f"  {Cor.AMARELO}RESOLUÇÃO DNS:{Cor.RESET}")
    print(f"  {'─'*55}")
    try:
        ip = socket.gethostbyname(dominio)
        print(f"  {Cor.VERDE}  ✓ A Record (IPv4)      :{Cor.RESET} {ip}")
    except:
        print(f"  {Cor.VERMELHO}  ✗ A Record             : Não resolvido{Cor.RESET}")

    try:
        info = socket.getaddrinfo(dominio, None, socket.AF_INET6)
        if info:
            ipv6 = info[0][4][0]
            print(f"  {Cor.VERDE}  ✓ AAAA Record (IPv6)   :{Cor.RESET} {ipv6}")
    except:
        print(f"  {Cor.AMARELO}  ? AAAA Record          : Não disponível{Cor.RESET}")

    try:
        hostname, _, _ = socket.gethostbyaddr(socket.gethostbyname(dominio))
        print(f"  {Cor.VERDE}  ✓ PTR (Reverse DNS)    :{Cor.RESET} {hostname}")
    except:
        print(f"  {Cor.AMARELO}  ? PTR Record           : Não disponível{Cor.RESET}")

    # Verificar portas de email
    print(f"\n  {Cor.AMARELO}PORTAS DE EMAIL:{Cor.RESET}")
    print(f"  {'─'*55}")
    portas_email = {
        25:  "SMTP (envio)",
        465: "SMTPS (SSL)",
        587: "SMTP (STARTTLS)",
        110: "POP3",
        995: "POP3S (SSL)",
        143: "IMAP",
        993: "IMAPS (SSL)",
    }
    for porta, descricao in portas_email.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            resultado_conn = s.connect_ex((dominio, porta))
            s.close()
            if resultado_conn == 0:
                print(f"  {Cor.VERDE}  ✓ Porta {porta:<6}{Cor.RESET} {descricao} — {Cor.VERDE}ABERTA{Cor.RESET}")
            else:
                print(f"  {Cor.VERMELHO}  ✗ Porta {porta:<6}{Cor.RESET} {descricao} — {Cor.VERMELHO}FECHADA{Cor.RESET}")
        except:
            print(f"  {Cor.AMARELO}  ? Porta {porta:<6}{Cor.RESET} {descricao} — {Cor.AMARELO}ERRO{Cor.RESET}")

    # Verificar registos de segurança via HTTP (alternativa sem dig)
    print(f"\n  {Cor.AMARELO}REGISTOS DE SEGURANÇA DE EMAIL:{Cor.RESET}")
    print(f"  {'─'*55}")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    # Verificar SPF, DMARC via DNS over HTTPS (DoH)
    doh_queries = {
        "SPF":   f"https://dns.google/resolve?name={dominio}&type=TXT",
        "DMARC": f"https://dns.google/resolve?name=_dmarc.{dominio}&type=TXT",
        "DKIM":  f"https://dns.google/resolve?name=default._domainkey.{dominio}&type=TXT",
    }

    for registo, url_doh in doh_queries.items():
        try:
            req = urllib.request.Request(url_doh, headers={"Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
                dados = json.loads(resp.read().decode())
                respostas = dados.get("Answer", [])
                encontrado = False
                for r in respostas:
                    if r.get("type") == 16:  # TXT record
                        valor = r.get("data", "")
                        if registo == "SPF" and "v=spf1" in valor:
                            print(f"  {Cor.VERDE}  ✓ SPF   :{Cor.RESET} {valor[:80]}...")
                            encontrado = True
                        elif registo == "DMARC" and "v=DMARC1" in valor:
                            print(f"  {Cor.VERDE}  ✓ DMARC :{Cor.RESET} {valor[:80]}...")
                            encontrado = True
                        elif registo == "DKIM" and "v=DKIM1" in valor:
                            print(f"  {Cor.VERDE}  ✓ DKIM  :{Cor.RESET} {valor[:80]}...")
                            encontrado = True
                if not encontrado:
                    print(f"  {Cor.VERMELHO}  ✗ {registo:<6}:{Cor.RESET} Não configurado")
        except Exception as e:
            print(f"  {Cor.AMARELO}  ? {registo:<6}: Não foi possível verificar{Cor.RESET}")

    # Info do provedor
    print(f"\n  {Cor.AMARELO}IDENTIFICAÇÃO DO PROVEDOR:{Cor.RESET}")
    print(f"  {'─'*55}")
    if dominio in PROVEDORES_CONHECIDOS:
        print(f"  {Cor.VERDE}  ✓ Provedor:{Cor.RESET} {PROVEDORES_CONHECIDOS[dominio]}")
    elif dominio in DOMINIOS_DESCARTAVEIS:
        print(f"  {Cor.VERMELHO}  ⚠ DOMÍNIO DESCARTÁVEL/TEMPORÁRIO DETECTADO{Cor.RESET}")
    else:
        print(f"  {Cor.AMARELO}  ? Domínio personalizado ou empresarial{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 3 — VERIFICAÇÃO SMTP
# ══════════════════════════════════════════════════════════════════════

def verificar_smtp():
    separador("FERRAMENTA 3 — VERIFICAÇÃO SMTP (Existência da Caixa)")

    print(f"""
  {Cor.AMARELO}⚠️  AVISO:{Cor.RESET} Esta ferramenta usa o protocolo SMTP VRFY/RCPT TO
  para verificar se uma caixa de correio existe no servidor.
  Use apenas em sistemas que tens autorização para testar.
    """)

    email = input(f"{Cor.AMARELO}  [?] Email a verificar: {Cor.RESET}").strip()
    if not re.match(r'^[^@]+@[^@]+\.[^@]+$', email):
        print(f"{Cor.VERMELHO}  [!] Formato de email inválido.{Cor.RESET}")
        return

    dominio = email.split("@")[1]
    print(f"\n{Cor.CIANO}  [*] Verificando: {email}{Cor.RESET}")

    # Obter servidor MX
    print(f"\n  {Cor.AMARELO}A obter servidor MX...{Cor.RESET}")
    servidor_mx = None

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        url_mx = f"https://dns.google/resolve?name={dominio}&type=MX"
        req = urllib.request.Request(url_mx, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
            dados = json.loads(resp.read().decode())
            mx_records = dados.get("Answer", [])
            if mx_records:
                mx_data = mx_records[0].get("data", "")
                partes_mx = mx_data.split()
                servidor_mx = partes_mx[-1].rstrip(".")
                print(f"  {Cor.VERDE}  ✓ Servidor MX:{Cor.RESET} {servidor_mx}")
    except:
        pass

    if not servidor_mx:
        servidor_mx = dominio
        print(f"  {Cor.AMARELO}  ? A usar domínio directamente: {servidor_mx}{Cor.RESET}")

    # Tentativa SMTP
    print(f"\n  {Cor.AMARELO}A verificar via SMTP...{Cor.RESET}")
    resultado_smtp = "INDETERMINADO"

    try:
        with smtplib.SMTP(servidor_mx, 25, timeout=TIMEOUT) as smtp:
            smtp.ehlo("aofr-check.local")
            codigo_vrfy, msg_vrfy = smtp.verify(email)
            if codigo_vrfy in [250, 251, 252]:
                resultado_smtp = "EXISTE"
            else:
                resultado_smtp = "NÃO EXISTE"
    except smtplib.SMTPConnectError:
        # Tentar porta 587
        try:
            with smtplib.SMTP(servidor_mx, 587, timeout=TIMEOUT) as smtp:
                smtp.ehlo("aofr-check.local")
                smtp.starttls()
                smtp.ehlo()
                codigo, msg = smtp.rcpt(email)
                if codigo in [250, 251]:
                    resultado_smtp = "EXISTE"
                elif codigo == 550:
                    resultado_smtp = "NÃO EXISTE"
                else:
                    resultado_smtp = f"INCERTO (código {codigo})"
        except Exception as e:
            resultado_smtp = f"PORTA BLOQUEADA"
    except Exception as e:
        resultado_smtp = f"ERRO: {str(e)[:50]}"

    # Exibir resultado
    print(f"\n  {'─'*55}")
    if resultado_smtp == "EXISTE":
        print(f"  {Cor.VERDE}{Cor.BOLD}  ✅ CAIXA EXISTE: {email}{Cor.RESET}")
    elif resultado_smtp == "NÃO EXISTE":
        print(f"  {Cor.VERMELHO}{Cor.BOLD}  ❌ CAIXA NÃO EXISTE: {email}{Cor.RESET}")
    else:
        print(f"  {Cor.AMARELO}{Cor.BOLD}  ⚠ RESULTADO: {resultado_smtp}{Cor.RESET}")
        print(f"  {Cor.AMARELO}  Nota: Muitos servidores bloqueiam verificação SMTP{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 4 — ENUMERAÇÃO DE EMAILS POR DOMÍNIO
# ══════════════════════════════════════════════════════════════════════

def enumerar_emails():
    separador("FERRAMENTA 4 — ENUMERAÇÃO DE EMAILS POR DOMÍNIO")

    dominio = input(f"\n{Cor.AMARELO}  [?] Domínio alvo (ex: empresa.com): {Cor.RESET}").strip()
    nome = input(f"{Cor.AMARELO}  [?] Nome (opcional, para padrões): {Cor.RESET}").strip().lower()
    sobrenome = input(f"{Cor.AMARELO}  [?] Sobrenome (opcional): {Cor.RESET}").strip().lower()

    emails_gerados = set()

    # Emails de sistema sempre incluídos
    for padrao in PADROES_USERNAME:
        if "{nome}" in padrao or "{sobrenome}" in padrao:
            if nome and sobrenome:
                try:
                    username = padrao.format(
                        nome=nome,
                        sobrenome=sobrenome,
                        **{
                            "nome[0]": nome[0] if nome else "",
                            "sobrenome[0]": sobrenome[0] if sobrenome else "",
                        }
                    )
                    emails_gerados.add(f"{username}@{dominio}")
                except:
                    pass
        else:
            emails_gerados.add(f"{padrao}@{dominio}")

    print(f"\n{Cor.CIANO}  [*] {len(emails_gerados)} emails gerados para {dominio}{Cor.RESET}\n")
    print(f"  {Cor.AMARELO}LISTA DE EMAILS GERADOS:{Cor.RESET}")
    print(f"  {'─'*55}")

    for i, email in enumerate(sorted(emails_gerados), 1):
        print(f"  {Cor.VERDE}  {i:>3}. {email}{Cor.RESET}")

    # Exportar
    exportar = input(f"\n{Cor.AMARELO}  [?] Exportar para TXT? (s/n): {Cor.RESET}").strip().lower()
    if exportar == "s":
        nome_ficheiro = f"AOFR_EMAILS_{dominio}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(nome_ficheiro, "w") as f:
            for email in sorted(emails_gerados):
                f.write(email + "\n")
        print(f"  {Cor.VERDE}  [✓] Exportado: {nome_ficheiro}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 5 — RELATÓRIO DE INVESTIGAÇÃO
# ══════════════════════════════════════════════════════════════════════

def relatorio_email():
    separador("FERRAMENTA 5 — RELATÓRIO COMPLETO DE INVESTIGAÇÃO DE EMAIL")

    email = input(f"\n{Cor.AMARELO}  [?] Email a investigar completamente: {Cor.RESET}").strip()
    if not re.match(r'^[^@]+@[^@]+\.[^@]+$', email):
        print(f"{Cor.VERMELHO}  [!] Formato inválido.{Cor.RESET}")
        return

    dominio = email.split("@")[1].lower()
    username_part = email.split("@")[0]
    timestamp = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

    print(f"\n{Cor.CIANO}  [*] A gerar relatório completo para: {email}{Cor.RESET}")
    print(f"  {Cor.CIANO}  [*] Aguarda...{Cor.RESET}\n")
    time.sleep(1)

    relatorio = []
    relatorio.append("═" * 70)
    relatorio.append("  AOFR TECH — RELATÓRIO DE INVESTIGAÇÃO DE EMAIL")
    relatorio.append(f"  Data/Hora : {timestamp}")
    relatorio.append(f"  Email     : {email}")
    relatorio.append(f"  Username  : {username_part}")
    relatorio.append(f"  Domínio   : {dominio}")
    relatorio.append("═" * 70)

    # Validação
    relatorio.append("\n  [1] VALIDAÇÃO DE FORMATO")
    relatorio.append("  " + "─" * 50)
    padrao = r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$'
    valido = bool(re.match(padrao, email))
    relatorio.append(f"  Formato válido : {'✓ SIM' if valido else '✗ NÃO'}")
    relatorio.append(f"  Descartável    : {'✗ SIM — SUSPEITO' if dominio in DOMINIOS_DESCARTAVEIS else '✓ NÃO'}")

    # Provedor
    relatorio.append("\n  [2] PROVEDOR")
    relatorio.append("  " + "─" * 50)
    if dominio in PROVEDORES_CONHECIDOS:
        relatorio.append(f"  Provedor : {PROVEDORES_CONHECIDOS[dominio]}")
    else:
        relatorio.append(f"  Provedor : Domínio personalizado/empresarial")

    # Resolução DNS
    relatorio.append("\n  [3] RESOLUÇÃO DNS")
    relatorio.append("  " + "─" * 50)
    try:
        ip = socket.gethostbyname(dominio)
        relatorio.append(f"  IP (A Record) : {ip}")
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            relatorio.append(f"  Hostname PTR  : {hostname}")
        except:
            relatorio.append(f"  Hostname PTR  : Não disponível")
    except:
        relatorio.append(f"  IP            : Não resolvido")

    # Portas
    relatorio.append("\n  [4] PORTAS DE EMAIL")
    relatorio.append("  " + "─" * 50)
    portas = {25: "SMTP", 587: "STARTTLS", 465: "SMTPS", 993: "IMAPS", 995: "POP3S"}
    for porta, nome_porta in portas.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            r = s.connect_ex((dominio, porta))
            s.close()
            estado = "ABERTA" if r == 0 else "FECHADA"
            relatorio.append(f"  Porta {porta:<5} ({nome_porta:<9}): {estado}")
        except:
            relatorio.append(f"  Porta {porta:<5} ({nome_porta:<9}): ERRO")

    relatorio.append("\n" + "═" * 70)
    relatorio.append("  AOFR TECH © 2025 — Uso exclusivo em ambientes autorizados")
    relatorio.append("═" * 70)

    # Exibir
    for linha in relatorio:
        print(f"  {Cor.CIANO}{linha}{Cor.RESET}" if "═" in linha or "─" in linha else f"  {linha}")

    # Guardar
    nome_ficheiro = f"AOFR_EMAIL_REPORT_{username_part}_{dominio}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(nome_ficheiro, "w", encoding="utf-8") as f:
        f.write("\n".join(relatorio))
    print(f"\n  {Cor.VERDE}  [✓] Relatório guardado: {nome_ficheiro}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# MENU PRINCIPAL
# ══════════════════════════════════════════════════════════════════════

def menu_principal():
    banner()

    while True:
        separador("MENU PRINCIPAL")
        print(f"""
  {Cor.VERDE}[1]{Cor.RESET} Validação de Formato e Sintaxe de Email
  {Cor.VERDE}[2]{Cor.RESET} Investigação de Domínio (MX, SPF, DKIM, DMARC)
  {Cor.VERDE}[3]{Cor.RESET} Verificação SMTP (Existência da Caixa)
  {Cor.VERDE}[4]{Cor.RESET} Enumeração de Emails por Domínio
  {Cor.VERDE}[5]{Cor.RESET} Relatório Completo de Investigação
  {Cor.VERMELHO}[0]{Cor.RESET} Sair
        """)

        opcao = input(f"{Cor.AMARELO}  [?] Escolhe uma ferramenta: {Cor.RESET}").strip()

        if opcao == "1":
            validar_email()
        elif opcao == "2":
            investigar_dominio()
        elif opcao == "3":
            verificar_smtp()
        elif opcao == "4":
            enumerar_emails()
        elif opcao == "5":
            relatorio_email()
        elif opcao == "0":
            print(f"\n{Cor.CIANO}  AOFR TECH — Atitude · Orientação · Força · Resultado{Cor.RESET}\n")
            sys.exit(0)
        else:
            print(f"\n{Cor.VERMELHO}  [!] Opção inválida.{Cor.RESET}")

        input(f"\n{Cor.AMARELO}  [Enter] para continuar...{Cor.RESET}")

if __name__ == "__main__":
    try:
        menu_principal()
    except KeyboardInterrupt:
        print(f"\n\n{Cor.AMARELO}  [!] Interrompido pelo utilizador.{Cor.RESET}\n")
        sys.exit(0)
