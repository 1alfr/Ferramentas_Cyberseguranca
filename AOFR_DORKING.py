#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
║         Atitude  ·  Orientação  ·  Força  ·  Resultado               ║
║          Autor: Alfredo Ociola Francisco Romano                       ║
╚══════════════════════════════════════════════════════════════════════╝

  MÓDULO 11 — GOOGLE DORKING OSINT
  Ficheiro: AOFR_DORKING.py
  Versão: 1.0.0

  FERRAMENTAS:
  ├─ Ferramenta 1 │ Gerador de dorks por categoria (ficheiros, login, etc.)
  ├─ Ferramenta 2 │ Dorks de reconhecimento de alvo (domínio/empresa)
  ├─ Ferramenta 3 │ Dorks de descoberta de vulnerabilidades
  ├─ Ferramenta 4 │ Dorks de exposição de dados sensíveis
  └─ Ferramenta 5 │ Exportador de relatório de dorks

  Dependências │ Biblioteca padrão Python 3.8+
  Nota         │ Este módulo GERA os dorks — a pesquisa é feita pelo utilizador
               │ no browser, evitando bloqueios automáticos do Google.
"""

import sys
import json
import urllib.parse
import webbrowser
from datetime import datetime

# ══════════════════════════════════════════════════════════════════════
# CONFIGURAÇÃO
# ══════════════════════════════════════════════════════════════════════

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

# ══════════════════════════════════════════════════════════════════════
# BASE DE DADOS DE DORKS
# ══════════════════════════════════════════════════════════════════════

DORKS_FICHEIROS_SENSIVEIS = [
    ('site:{alvo} filetype:pdf "confidential"',        "PDFs confidenciais"),
    ('site:{alvo} filetype:xls "password"',            "Excel com passwords"),
    ('site:{alvo} filetype:xlsx "username"',           "Excel com usernames"),
    ('site:{alvo} filetype:doc "internal use only"',   "Documentos internos"),
    ('site:{alvo} filetype:sql "INSERT INTO"',         "Dumps SQL expostos"),
    ('site:{alvo} filetype:log "error"',               "Ficheiros de log"),
    ('site:{alvo} filetype:env',                       "Ficheiros .env"),
    ('site:{alvo} filetype:cfg',                       "Ficheiros de configuração"),
    ('site:{alvo} filetype:ini "password"',            "INI com passwords"),
    ('site:{alvo} filetype:bak',                       "Backups expostos"),
    ('site:{alvo} filetype:old',                       "Ficheiros .old"),
    ('site:{alvo} filetype:txt "password"',            "TXT com passwords"),
    ('site:{alvo} filetype:php "db_password"',         "PHP com credenciais DB"),
    ('site:{alvo} filetype:config "password"',         "Configs com passwords"),
    ('site:{alvo} filetype:xml "password"',            "XML com passwords"),
    ('site:{alvo} filetype:json "api_key"',            "JSON com API keys"),
    ('site:{alvo} filetype:yaml "secret"',             "YAML com secrets"),
    ('site:{alvo} filetype:pem',                       "Certificados/chaves PEM"),
    ('site:{alvo} filetype:key',                       "Ficheiros de chave"),
    ('site:{alvo} filetype:p12',                       "Certificados P12"),
]

DORKS_PAINEIS_ADMIN = [
    ('site:{alvo} inurl:admin',                        "Painéis admin"),
    ('site:{alvo} inurl:login',                        "Páginas de login"),
    ('site:{alvo} inurl:wp-admin',                     "WordPress admin"),
    ('site:{alvo} inurl:administrator',                "Joomla/outros admin"),
    ('site:{alvo} inurl:phpmyadmin',                   "phpMyAdmin"),
    ('site:{alvo} inurl:cpanel',                       "cPanel"),
    ('site:{alvo} inurl:webmail',                      "Webmail"),
    ('site:{alvo} inurl:dashboard',                    "Dashboards"),
    ('site:{alvo} inurl:backend',                      "Backends"),
    ('site:{alvo} inurl:manage',                       "Painéis de gestão"),
    ('site:{alvo} inurl:console',                      "Consolas web"),
    ('site:{alvo} inurl:portal',                       "Portais"),
    ('site:{alvo} inurl:panel',                        "Painéis"),
    ('site:{alvo} inurl:control',                      "Painéis de controlo"),
    ('site:{alvo} inurl:cms',                          "CMS"),
    ('site:{alvo} intitle:"admin panel"',              "Título Admin Panel"),
    ('site:{alvo} intitle:"login" inurl:admin',        "Login admin"),
    ('site:{alvo} inurl:wp-login.php',                 "WordPress login"),
    ('site:{alvo} inurl:user/login',                   "User login Drupal"),
    ('site:{alvo} inurl:signin',                       "Páginas signin"),
]

DORKS_VULNERABILIDADES = [
    ('site:{alvo} inurl:"?id=" intext:"mysql_fetch"',  "SQL Injection clássico"),
    ('site:{alvo} inurl:".php?id="',                   "PHP ID params"),
    ('site:{alvo} inurl:"index.php?page="',            "LFI potencial"),
    ('site:{alvo} inurl:"?cat=" OR inurl:"?item="',    "Params suspeitos"),
    ('site:{alvo} intext:"sql syntax near"',           "Erros SQL expostos"),
    ('site:{alvo} intext:"Warning: mysql_"',           "Erros MySQL expostos"),
    ('site:{alvo} intext:"ORA-01756"',                 "Erros Oracle expostos"),
    ('site:{alvo} intext:"Microsoft OLE DB"',          "Erros MSSQL"),
    ('site:{alvo} intext:"You have an error in your SQL"', "Erros SQL genéricos"),
    ('site:{alvo} inurl:"wp-content/uploads"',         "WordPress uploads"),
    ('site:{alvo} intitle:"Index of /"',               "Directory listing"),
    ('site:{alvo} intitle:"Apache Status"',            "Apache status page"),
    ('site:{alvo} intitle:"phpinfo()"',                "phpinfo exposto"),
    ('site:{alvo} intext:"PHP Parse error"',           "Erros PHP expostos"),
    ('site:{alvo} inurl:"server-status"',              "Apache server-status"),
    ('site:{alvo} inurl:".git" intitle:"Index of"',    "Git repo exposto"),
    ('site:{alvo} inurl:"/.svn/"',                     "SVN repo exposto"),
    ('site:{alvo} intitle:"Test Page" "Apache"',       "Páginas de teste Apache"),
    ('site:{alvo} inurl:"/.env"',                      "Ficheiro .env exposto"),
    ('site:{alvo} inurl:"/api/" intitle:"Index of"',   "API directory listing"),
]

DORKS_DADOS_SENSIVEIS = [
    ('site:{alvo} "password" filetype:log',            "Passwords em logs"),
    ('site:{alvo} "username" "password" filetype:txt', "Credenciais em TXT"),
    ('site:{alvo} intext:"BEGIN RSA PRIVATE KEY"',     "Chave RSA privada exposta"),
    ('site:{alvo} intext:"BEGIN OPENSSH PRIVATE KEY"', "Chave SSH privada"),
    ('site:{alvo} "api_key" OR "api_secret"',          "API keys expostas"),
    ('site:{alvo} "AWS_ACCESS_KEY_ID"',                "AWS credentials"),
    ('site:{alvo} "PRIVATE KEY"',                      "Chaves privadas"),
    ('site:{alvo} intext:"token" filetype:json',       "Tokens em JSON"),
    ('site:{alvo} "client_secret"',                    "Client secrets OAuth"),
    ('site:{alvo} "connectionString" "password"',      "Connection strings"),
    ('site:{alvo} intext:"db_password"',               "Passwords de BD"),
    ('site:{alvo} "Authorization: Bearer"',            "Bearer tokens"),
    ('site:{alvo} filetype:sql "password"',            "Passwords em SQL"),
    ('site:{alvo} "smtp_password" OR "mail_password"', "Passwords de email"),
    ('site:{alvo} "secret_key" filetype:py',           "Secret keys Python"),
    ('site:{alvo} "APP_KEY=" filetype:env',            "Laravel APP_KEY"),
    ('site:{alvo} "DB_PASSWORD=" filetype:env',        "Laravel DB password"),
    ('site:{alvo} "STRIPE_SECRET"',                    "Chaves Stripe"),
    ('site:{alvo} "PAYPAL_SECRET"',                    "Chaves PayPal"),
    ('site:{alvo} intext:"firebase" "apiKey"',         "Firebase API keys"),
]

DORKS_INFORMACAO_GERAL = [
    ('site:{alvo}',                                     "Todos os resultados indexados"),
    ('site:{alvo} -www',                                "Subdomínios (sem www)"),
    ('related:{alvo}',                                  "Sites relacionados"),
    ('link:{alvo}',                                     "Sites que ligam ao alvo"),
    ('cache:{alvo}',                                    "Cache do Google"),
    ('site:{alvo} inurl:email OR inurl:contact',        "Páginas de contacto"),
    ('site:{alvo} intitle:"404" OR intitle:"error"',    "Páginas de erro"),
    ('site:{alvo} "powered by" cms',                    "CMS usado"),
    ('site:{alvo} "powered by Laravel"',                "Sites Laravel"),
    ('site:{alvo} "powered by WordPress"',              "Sites WordPress"),
    ('site:{alvo} inurl:sitemap',                       "Sitemap XML"),
    ('site:{alvo} inurl:robots.txt',                    "Robots.txt"),
    ('site:{alvo} "Proudly powered by"',                "Framework exposta"),
    ('site:{alvo} intitle:"Welcome to" OR intitle:"Default"', "Páginas padrão"),
    ('"{alvo}" email OR contact',                       "Emails públicos"),
    ('"{alvo}" linkedin',                               "Funcionários LinkedIn"),
    ('"{alvo}" filetype:ppt OR filetype:pdf',           "Apresentações públicas"),
    ('"{alvo}" "job" OR "career" OR "vaga"',            "Ofertas de emprego (tech stack)"),
    ('site:{alvo} intitle:"Swagger"',                   "Documentação API Swagger"),
    ('site:{alvo} inurl:api-docs OR inurl:swagger',     "Swagger/OpenAPI exposto"),
]

MOTORES_BUSCA = {
    "Google":    "https://www.google.com/search?q=",
    "Bing":      "https://www.bing.com/search?q=",
    "DuckDuckGo":"https://duckduckgo.com/?q=",
    "Brave":     "https://search.brave.com/search?q=",
    "Yandex":    "https://yandex.com/search/?text=",
}

def banner():
    print(f"""
{Cor.CIANO}{Cor.BOLD}
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
╚══════════════════════════════════════════════════════════════════════╝
{Cor.RESET}
{Cor.AMARELO}  MÓDULO 11 — GOOGLE DORKING OSINT | Versão {VERSION}
  Uso exclusivo em ambientes autorizados
  Nota: Este módulo GERA os dorks para pesquisa manual no browser
{Cor.RESET}""")

def separador(titulo=""):
    linha = "═" * 70
    if titulo:
        print(f"\n{Cor.CIANO}{linha}{Cor.RESET}")
        print(f"{Cor.BOLD}{Cor.AMARELO}  {titulo}{Cor.RESET}")
        print(f"{Cor.CIANO}{linha}{Cor.RESET}")
    else:
        print(f"{Cor.CIANO}{linha}{Cor.RESET}")

def gerar_url_busca(dork, motor="Google"):
    base_url = MOTORES_BUSCA.get(motor, MOTORES_BUSCA["Google"])
    return base_url + urllib.parse.quote_plus(dork)

def exibir_dorks(dorks, alvo, titulo, motor="Google"):
    print(f"\n  {Cor.AMARELO}{titulo} — Alvo: {alvo}{Cor.RESET}")
    print(f"  {'─'*65}")

    resultado = []
    for i, (dork, descricao) in enumerate(dorks, 1):
        dork_formatado = dork.replace("{alvo}", alvo)
        url = gerar_url_busca(dork_formatado, motor)
        resultado.append({"numero": i, "dork": dork_formatado, "descricao": descricao, "url": url})
        print(f"\n  {Cor.VERDE}[{i:02d}] {descricao}{Cor.RESET}")
        print(f"       {Cor.CIANO}Dork:{Cor.RESET} {dork_formatado}")
        print(f"       {Cor.AZUL}URL :{Cor.RESET} {url[:100]}...")

    return resultado

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 1 — DORKS POR CATEGORIA
# ══════════════════════════════════════════════════════════════════════

def dorks_por_categoria():
    separador("FERRAMENTA 1 — GERADOR DE DORKS POR CATEGORIA")

    alvo = input(f"\n{Cor.AMARELO}  [?] Domínio/alvo (ex: empresa.com): {Cor.RESET}").strip()
    if not alvo:
        print(f"{Cor.VERMELHO}  [!] Alvo inválido.{Cor.RESET}")
        return

    print(f"\n  {Cor.AMARELO}Categorias disponíveis:{Cor.RESET}")
    categorias = [
        ("1", "Ficheiros Sensíveis",        DORKS_FICHEIROS_SENSIVEIS),
        ("2", "Painéis de Administração",   DORKS_PAINEIS_ADMIN),
        ("3", "Vulnerabilidades",           DORKS_VULNERABILIDADES),
        ("4", "Dados Sensíveis",            DORKS_DADOS_SENSIVEIS),
        ("5", "Informação Geral",           DORKS_INFORMACAO_GERAL),
        ("6", "TODAS AS CATEGORIAS",        None),
    ]

    for num, nome, _ in categorias:
        print(f"  [{num}] {nome}")

    escolha = input(f"\n{Cor.AMARELO}  [?] Categoria: {Cor.RESET}").strip()

    print(f"\n  {Cor.AMARELO}Motor de busca:{Cor.RESET}")
    for i, motor in enumerate(MOTORES_BUSCA.keys(), 1):
        print(f"  [{i}] {motor}")
    motor_escolha = input(f"\n{Cor.AMARELO}  [?] Motor (1-{len(MOTORES_BUSCA)}): {Cor.RESET}").strip()
    motor_nome = list(MOTORES_BUSCA.keys())[int(motor_escolha)-1] if motor_escolha.isdigit() and 1 <= int(motor_escolha) <= len(MOTORES_BUSCA) else "Google"

    todos_dorks = []

    if escolha == "6":
        for _, nome_cat, lista_dorks in categorias[:-1]:
            dorks_gerados = exibir_dorks(lista_dorks, alvo, nome_cat, motor_nome)
            todos_dorks.extend(dorks_gerados)
    else:
        for num, nome_cat, lista_dorks in categorias:
            if num == escolha and lista_dorks:
                dorks_gerados = exibir_dorks(lista_dorks, alvo, nome_cat, motor_nome)
                todos_dorks.extend(dorks_gerados)
                break

    # Abrir no browser
    if todos_dorks:
        print(f"\n  {Cor.AMARELO}[?] Abrir dorks no browser?{Cor.RESET}")
        print(f"  [n] Nenhum  [número] Abrir dork específico  [all] Abrir todos (cuidado!)")
        abrir = input(f"\n{Cor.AMARELO}  [?] Escolha: {Cor.RESET}").strip().lower()

        if abrir == "all":
            for d in todos_dorks[:5]:  # Máximo 5 para não abrir demasiados
                webbrowser.open(d["url"])
                print(f"  {Cor.VERDE}  ✓ Aberto: {d['descricao']}{Cor.RESET}")
        elif abrir.isdigit():
            idx = int(abrir) - 1
            if 0 <= idx < len(todos_dorks):
                webbrowser.open(todos_dorks[idx]["url"])
                print(f"  {Cor.VERDE}  ✓ Aberto no browser{Cor.RESET}")

    return todos_dorks

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 2 — RECONHECIMENTO DE ALVO
# ══════════════════════════════════════════════════════════════════════

def reconhecimento_alvo():
    separador("FERRAMENTA 2 — DORKS DE RECONHECIMENTO DE ALVO")

    alvo = input(f"\n{Cor.AMARELO}  [?] Domínio/empresa alvo: {Cor.RESET}").strip()
    if not alvo:
        return

    print(f"\n{Cor.CIANO}  [*] Gerando dorks de reconhecimento para: {alvo}{Cor.RESET}\n")

    # Dorks específicos de reconhecimento
    dorks_recon = [
        # Mapeamento do site
        (f"site:{alvo}", "Todos os resultados no Google"),
        (f"site:{alvo} -www", "Subdomínios descobertos"),
        (f"site:{alvo} inurl:sitemap.xml", "Sitemap XML"),
        (f"site:{alvo} inurl:robots.txt", "Robots.txt (caminhos proibidos)"),

        # Tecnologias
        (f"site:{alvo} \"powered by\"", "Tecnologias usadas"),
        (f"site:{alvo} intitle:\"Swagger UI\"", "APIs Swagger expostas"),
        (f"site:{alvo} inurl:swagger OR inurl:api-docs", "Documentação de API"),
        (f"site:{alvo} \"X-Powered-By\"", "Cabeçalhos de tecnologia"),

        # Pessoas/Contactos
        (f"\"{alvo}\" site:linkedin.com", "Funcionários no LinkedIn"),
        (f"\"{alvo}\" \"@{alvo}\"", "Emails públicos do domínio"),
        (f"site:{alvo} inurl:contact OR inurl:about", "Páginas de contacto/sobre"),
        (f"\"{alvo}\" filetype:pdf", "PDFs públicos"),

        # Infra e servidores
        (f"site:{alvo} intitle:\"Apache HTTP Server\"", "Servidores Apache"),
        (f"site:{alvo} intitle:\"Welcome to nginx\"", "Servidores Nginx"),
        (f"site:{alvo} intitle:\"IIS Windows Server\"", "Servidores IIS"),
        (f"ip:{alvo}", "IP do servidor (Bing)"),

        # Redes sociais e menções
        (f"\"{alvo}\" site:twitter.com OR site:x.com", "Menções no Twitter/X"),
        (f"\"{alvo}\" site:facebook.com", "Páginas no Facebook"),
        (f"\"{alvo}\" site:github.com", "Repositórios GitHub"),
        (f"\"{alvo}\" site:pastebin.com", "Menções no Pastebin"),
    ]

    for i, (dork, descricao) in enumerate(dorks_recon, 1):
        url = gerar_url_busca(dork)
        print(f"  {Cor.VERDE}[{i:02d}]{Cor.RESET} {Cor.BOLD}{descricao}{Cor.RESET}")
        print(f"       {Cor.CIANO}{dork}{Cor.RESET}")
        print(f"       {Cor.AZUL}{url[:90]}...{Cor.RESET}\n")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 3 — DORKS DE VULNERABILIDADES
# ══════════════════════════════════════════════════════════════════════

def dorks_vulnerabilidades():
    separador("FERRAMENTA 3 — DORKS DE DESCOBERTA DE VULNERABILIDADES")

    alvo = input(f"\n{Cor.AMARELO}  [?] Domínio alvo: {Cor.RESET}").strip()
    if not alvo:
        return

    print(f"\n  {Cor.AMARELO}Tipo de vulnerabilidade:{Cor.RESET}")
    tipos = [
        ("1", "Injecção SQL"),
        ("2", "Exposição de ficheiros/directórios"),
        ("3", "Configurações incorrectas"),
        ("4", "Erros e debug"),
        ("5", "Todas"),
    ]
    for num, nome in tipos:
        print(f"  [{num}] {nome}")

    tipo = input(f"\n{Cor.AMARELO}  [?] Tipo: {Cor.RESET}").strip()

    dorks_sqli = [
        (f"site:{alvo} inurl:\"?id=\"", "Parâmetros ID em URL"),
        (f"site:{alvo} inurl:\".php?\" intext:\"error\"", "Erros PHP em páginas"),
        (f"site:{alvo} intext:\"mysql_fetch\" OR intext:\"mysql_num_rows\"", "Funções MySQL expostas"),
        (f"site:{alvo} intext:\"Warning: mysql_\" ", "Warnings MySQL"),
        (f"site:{alvo} \"You have an error in your SQL syntax\"", "Erros SQL syntax"),
        (f"site:{alvo} inurl:\"index.php?\" -filetype:pdf", "PHP com params"),
    ]

    dorks_ficheiros = [
        (f"site:{alvo} intitle:\"Index of /\"", "Directory listing activo"),
        (f"site:{alvo} intitle:\"Index of\" inurl:backup", "Backups expostos"),
        (f"site:{alvo} inurl:\".git\" intitle:\"Index of\"", "Repositório Git exposto"),
        (f"site:{alvo} inurl:\"/.svn/\"", "SVN exposto"),
        (f"site:{alvo} intitle:\"Index of\" inurl:config", "Configs expostas"),
        (f"site:{alvo} intitle:\"Index of\" inurl:upload", "Uploads expostos"),
    ]

    dorks_config = [
        (f"site:{alvo} intitle:\"phpinfo()\"", "phpinfo exposto"),
        (f"site:{alvo} inurl:\"/server-status\"", "Apache server-status"),
        (f"site:{alvo} inurl:\"/server-info\"", "Apache server-info"),
        (f"site:{alvo} intitle:\"Tomcat\" intitle:\"Administration\"", "Tomcat admin"),
        (f"site:{alvo} inurl:\":8080\" OR inurl:\":8443\"", "Portas alternativas"),
        (f"site:{alvo} intitle:\"Welcome\" \"test page\"", "Páginas de teste"),
    ]

    dorks_erros = [
        (f"site:{alvo} intext:\"Fatal error:\"", "Erros fatais PHP"),
        (f"site:{alvo} intext:\"Stack trace:\"", "Stack traces expostos"),
        (f"site:{alvo} intitle:\"500 Internal Server Error\"", "Erros 500"),
        (f"site:{alvo} intitle:\"Debug\" intext:\"Exception\"", "Debug activo"),
        (f"site:{alvo} intext:\"Traceback (most recent call\"", "Erros Python expostos"),
        (f"site:{alvo} intext:\"NullPointerException\"", "Erros Java expostos"),
    ]

    todos = []
    if tipo in ["1", "5"]:
        todos.extend(exibir_dorks(dorks_sqli, alvo, "Injecção SQL", "Google"))
    if tipo in ["2", "5"]:
        todos.extend(exibir_dorks(dorks_ficheiros, alvo, "Exposição de Ficheiros", "Google"))
    if tipo in ["3", "5"]:
        todos.extend(exibir_dorks(dorks_config, alvo, "Configurações Incorrectas", "Google"))
    if tipo in ["4", "5"]:
        todos.extend(exibir_dorks(dorks_erros, alvo, "Erros e Debug", "Google"))

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 4 — DADOS SENSÍVEIS
# ══════════════════════════════════════════════════════════════════════

def dorks_dados_sensiveis():
    separador("FERRAMENTA 4 — DORKS DE EXPOSIÇÃO DE DADOS SENSÍVEIS")

    alvo = input(f"\n{Cor.AMARELO}  [?] Domínio alvo: {Cor.RESET}").strip()
    if not alvo:
        return

    print(f"\n{Cor.VERMELHO}  ⚠ ATENÇÃO: Estes dorks podem revelar dados críticos.{Cor.RESET}")
    print(f"  {Cor.VERMELHO}  Use apenas em sistemas com autorização escrita!{Cor.RESET}\n")

    dorks_gerados = exibir_dorks(DORKS_DADOS_SENSIVEIS, alvo, "Dados Sensíveis", "Google")

    # Dorks adicionais específicos para Laravel (dado que o utilizador trabalha com Laravel)
    print(f"\n  {Cor.AMARELO}DORKS ESPECÍFICOS LARAVEL/PHP:{Cor.RESET}")
    print(f"  {'─'*65}")
    dorks_laravel = [
        (f"site:{alvo} inurl:\"/.env\"",                   "Ficheiro .env Laravel"),
        (f"site:{alvo} \"APP_KEY=\" OR \"APP_DEBUG=true\"","APP_KEY ou DEBUG activo"),
        (f"site:{alvo} inurl:\"/storage/logs\"",           "Logs Laravel expostos"),
        (f"site:{alvo} intitle:\"Laravel\" intext:\"500\"","Erros Laravel"),
        (f"site:{alvo} inurl:\"/vendor/\"",                "Vendor exposto"),
        (f"site:{alvo} \"DB_USERNAME\" OR \"DB_PASSWORD\"","Credenciais BD Laravel"),
        (f"site:{alvo} inurl:\"/api/\" intitle:\"Index\"", "API directory listing"),
        (f"site:{alvo} intitle:\"Whoops\" OR intitle:\"exception\"", "Debug Laravel activo"),
    ]

    for i, (dork, descricao) in enumerate(dorks_laravel, 1):
        url = gerar_url_busca(dork)
        print(f"\n  {Cor.VERMELHO}[{i:02d}]{Cor.RESET} {descricao}")
        print(f"       {Cor.CIANO}{dork}{Cor.RESET}")
        print(f"       {Cor.AZUL}{url[:90]}...{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 5 — EXPORTADOR DE RELATÓRIO
# ══════════════════════════════════════════════════════════════════════

def exportar_relatorio_dorks():
    separador("FERRAMENTA 5 — EXPORTADOR DE RELATÓRIO DE DORKS")

    alvo = input(f"\n{Cor.AMARELO}  [?] Domínio alvo para relatório completo: {Cor.RESET}").strip()
    if not alvo:
        return

    motor = input(f"{Cor.AMARELO}  [?] Motor de busca (Google/Bing/DuckDuckGo) [Google]: {Cor.RESET}").strip() or "Google"
    if motor not in MOTORES_BUSCA:
        motor = "Google"

    print(f"\n{Cor.CIANO}  [*] A gerar relatório completo para: {alvo}{Cor.RESET}")

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    nome_txt = f"AOFR_DORKS_{alvo.replace('.','_')}_{timestamp}.txt"
    nome_json = f"AOFR_DORKS_{alvo.replace('.','_')}_{timestamp}.json"

    todas_categorias = [
        ("Ficheiros Sensíveis",        DORKS_FICHEIROS_SENSIVEIS),
        ("Painéis de Administração",   DORKS_PAINEIS_ADMIN),
        ("Vulnerabilidades",           DORKS_VULNERABILIDADES),
        ("Dados Sensíveis",            DORKS_DADOS_SENSIVEIS),
        ("Informação Geral",           DORKS_INFORMACAO_GERAL),
    ]

    relatorio_json = {
        "aofr_tech": "Google Dorking OSINT Report",
        "alvo": alvo,
        "motor_busca": motor,
        "data_hora": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
        "total_dorks": 0,
        "categorias": {}
    }

    linhas_txt = []
    linhas_txt.append("═" * 70)
    linhas_txt.append("  AOFR TECH — GOOGLE DORKING OSINT REPORT")
    linhas_txt.append(f"  Alvo      : {alvo}")
    linhas_txt.append(f"  Motor     : {motor}")
    linhas_txt.append(f"  Data/Hora : {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}")
    linhas_txt.append("═" * 70)

    total = 0
    for nome_cat, lista_dorks in todas_categorias:
        linhas_txt.append(f"\n  [{nome_cat.upper()}]")
        linhas_txt.append("  " + "─" * 55)
        relatorio_json["categorias"][nome_cat] = []

        for dork, descricao in lista_dorks:
            dork_fmt = dork.replace("{alvo}", alvo)
            url = gerar_url_busca(dork_fmt, motor)
            linhas_txt.append(f"\n  [{total+1:03d}] {descricao}")
            linhas_txt.append(f"  Dork : {dork_fmt}")
            linhas_txt.append(f"  URL  : {url}")
            relatorio_json["categorias"][nome_cat].append({
                "numero": total + 1,
                "descricao": descricao,
                "dork": dork_fmt,
                "url": url
            })
            total += 1

    linhas_txt.append(f"\n  TOTAL: {total} dorks gerados")
    linhas_txt.append("\n" + "═" * 70)
    linhas_txt.append("  AOFR TECH © 2025 — Uso exclusivo em ambientes autorizados")
    linhas_txt.append("═" * 70)

    relatorio_json["total_dorks"] = total

    # Guardar TXT
    with open(nome_txt, "w", encoding="utf-8") as f:
        f.write("\n".join(linhas_txt))
    print(f"\n  {Cor.VERDE}  [✓] TXT exportado : {nome_txt}{Cor.RESET}")

    # Guardar JSON
    with open(nome_json, "w", encoding="utf-8") as f:
        json.dump(relatorio_json, f, ensure_ascii=False, indent=2)
    print(f"  {Cor.VERDE}  [✓] JSON exportado: {nome_json}{Cor.RESET}")
    print(f"  {Cor.VERDE}  [✓] Total de dorks : {total}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# MENU PRINCIPAL
# ══════════════════════════════════════════════════════════════════════

def menu_principal():
    banner()
    while True:
        separador("MENU PRINCIPAL")
        print(f"""
  {Cor.VERDE}[1]{Cor.RESET} Gerador de Dorks por Categoria
  {Cor.VERDE}[2]{Cor.RESET} Dorks de Reconhecimento de Alvo
  {Cor.VERDE}[3]{Cor.RESET} Dorks de Descoberta de Vulnerabilidades
  {Cor.VERDE}[4]{Cor.RESET} Dorks de Exposição de Dados Sensíveis
  {Cor.VERDE}[5]{Cor.RESET} Exportar Relatório Completo de Dorks
  {Cor.VERMELHO}[0]{Cor.RESET} Sair

  {Cor.CIANO}Motores suportados: {', '.join(MOTORES_BUSCA.keys())}{Cor.RESET}
  {Cor.CIANO}Total de dorks na base: {len(DORKS_FICHEIROS_SENSIVEIS)+len(DORKS_PAINEIS_ADMIN)+len(DORKS_VULNERABILIDADES)+len(DORKS_DADOS_SENSIVEIS)+len(DORKS_INFORMACAO_GERAL)}{Cor.RESET}
        """)
        opcao = input(f"{Cor.AMARELO}  [?] Escolhe uma ferramenta: {Cor.RESET}").strip()

        if opcao == "1": dorks_por_categoria()
        elif opcao == "2": reconhecimento_alvo()
        elif opcao == "3": dorks_vulnerabilidades()
        elif opcao == "4": dorks_dados_sensiveis()
        elif opcao == "5": exportar_relatorio_dorks()
        elif opcao == "0":
            print(f"\n{Cor.CIANO}  AOFR TECH © 2025{Cor.RESET}\n")
            sys.exit(0)
        else:
            print(f"\n{Cor.VERMELHO}  [!] Opção inválida.{Cor.RESET}")

        input(f"\n{Cor.AMARELO}  [Enter] para continuar...{Cor.RESET}")

if __name__ == "__main__":
    try:
        menu_principal()
    except KeyboardInterrupt:
        print(f"\n\n{Cor.AMARELO}  [!] Interrompido.{Cor.RESET}\n")
        sys.exit(0)
