#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
║         Atitude  ·  Orientação  ·  Força  ·  Resultado               ║
║          Autor: Alfredo Ociola Francisco Romano                       ║
╚══════════════════════════════════════════════════════════════════════╝

  MÓDULO 7 — USERNAME OSINT (Sherlock-like)
  Ficheiro: AOFR_USERNAME_OSINT.py
  Versão: 1.0.0
  Uso exclusivo em ambientes autorizados

  FERRAMENTAS:
  ├─ Ferramenta 1 │ Pesquisa de Username em 100+ plataformas
  ├─ Ferramenta 2 │ Relatório detalhado de resultados
  ├─ Ferramenta 3 │ Exportação para TXT e CSV
  ├─ Ferramenta 4 │ Verificação de disponibilidade de username
  └─ Ferramenta 5 │ Análise de perfil e metadados HTTP

  Dependências │ Biblioteca padrão Python 3.8+ (zero instalação)
"""

import urllib.request
import urllib.error
import urllib.parse
import http.client
import threading
import time
import json
import csv
import os
import sys
import ssl
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ══════════════════════════════════════════════════════════════════════
# CONFIGURAÇÃO GLOBAL
# ══════════════════════════════════════════════════════════════════════

TIMEOUT = 10
MAX_THREADS = 20
VERSION = "1.0.0"

# Cores para terminal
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
# BASE DE DADOS DE PLATAFORMAS (100+)
# ══════════════════════════════════════════════════════════════════════

PLATAFORMAS = {
    # REDES SOCIAIS
    "GitHub":           {"url": "https://github.com/{}", "categoria": "Desenvolvimento"},
    "GitLab":           {"url": "https://gitlab.com/{}", "categoria": "Desenvolvimento"},
    "Twitter/X":        {"url": "https://x.com/{}", "categoria": "Social"},
    "Instagram":        {"url": "https://www.instagram.com/{}/", "categoria": "Social"},
    "Facebook":         {"url": "https://www.facebook.com/{}", "categoria": "Social"},
    "TikTok":           {"url": "https://www.tiktok.com/@{}", "categoria": "Social"},
    "YouTube":          {"url": "https://www.youtube.com/@{}", "categoria": "Social"},
    "LinkedIn":         {"url": "https://www.linkedin.com/in/{}", "categoria": "Profissional"},
    "Pinterest":        {"url": "https://www.pinterest.com/{}/", "categoria": "Social"},
    "Tumblr":           {"url": "https://{}.tumblr.com", "categoria": "Blog"},
    "Reddit":           {"url": "https://www.reddit.com/user/{}", "categoria": "Social"},
    "Snapchat":         {"url": "https://www.snapchat.com/add/{}", "categoria": "Social"},
    "Twitch":           {"url": "https://www.twitch.tv/{}", "categoria": "Gaming"},
    "Telegram":         {"url": "https://t.me/{}", "categoria": "Mensagens"},
    "Discord":          {"url": "https://discord.com/users/{}", "categoria": "Mensagens"},
    "WhatsApp":         {"url": "https://wa.me/{}", "categoria": "Mensagens"},

    # DESENVOLVIMENTO & TECH
    "StackOverflow":    {"url": "https://stackoverflow.com/users/{}", "categoria": "Desenvolvimento"},
    "HackerNews":       {"url": "https://news.ycombinator.com/user?id={}", "categoria": "Tech"},
    "Dev.to":           {"url": "https://dev.to/{}", "categoria": "Desenvolvimento"},
    "Codepen":          {"url": "https://codepen.io/{}", "categoria": "Desenvolvimento"},
    "Replit":           {"url": "https://replit.com/@{}", "categoria": "Desenvolvimento"},
    "Bitbucket":        {"url": "https://bitbucket.org/{}/", "categoria": "Desenvolvimento"},
    "Npm":              {"url": "https://www.npmjs.com/~{}", "categoria": "Desenvolvimento"},
    "PyPI":             {"url": "https://pypi.org/user/{}/", "categoria": "Desenvolvimento"},
    "Sourceforge":      {"url": "https://sourceforge.net/u/{}/profile/", "categoria": "Desenvolvimento"},
    "Hackerone":        {"url": "https://hackerone.com/{}", "categoria": "Cibersegurança"},
    "Bugcrowd":         {"url": "https://bugcrowd.com/{}", "categoria": "Cibersegurança"},
    "TryHackMe":        {"url": "https://tryhackme.com/p/{}", "categoria": "Cibersegurança"},
    "HackTheBox":       {"url": "https://app.hackthebox.com/users/{}","categoria": "Cibersegurança"},

    # MÚSICA & ENTRETENIMENTO
    "Spotify":          {"url": "https://open.spotify.com/user/{}", "categoria": "Música"},
    "SoundCloud":       {"url": "https://soundcloud.com/{}", "categoria": "Música"},
    "LastFM":           {"url": "https://www.last.fm/user/{}", "categoria": "Música"},
    "Mixcloud":         {"url": "https://www.mixcloud.com/{}/", "categoria": "Música"},
    "Bandcamp":         {"url": "https://{}.bandcamp.com", "categoria": "Música"},

    # FOTOGRAFIA & DESIGN
    "Flickr":           {"url": "https://www.flickr.com/people/{}/", "categoria": "Fotografia"},
    "500px":            {"url": "https://500px.com/p/{}", "categoria": "Fotografia"},
    "Behance":          {"url": "https://www.behance.net/{}", "categoria": "Design"},
    "Dribbble":         {"url": "https://dribbble.com/{}", "categoria": "Design"},
    "DeviantArt":       {"url": "https://{}.deviantart.com", "categoria": "Arte"},
    "ArtStation":       {"url": "https://www.artstation.com/{}", "categoria": "Arte"},

    # GAMING
    "Steam":            {"url": "https://steamcommunity.com/id/{}", "categoria": "Gaming"},
    "Xbox":             {"url": "https://account.xbox.com/en-US/profile?gamertag={}", "categoria": "Gaming"},
    "PSN":              {"url": "https://psnprofiles.com/{}", "categoria": "Gaming"},
    "Roblox":           {"url": "https://www.roblox.com/user.aspx?username={}", "categoria": "Gaming"},
    "Chess.com":        {"url": "https://www.chess.com/member/{}", "categoria": "Gaming"},
    "Lichess":          {"url": "https://lichess.org/@/{}", "categoria": "Gaming"},

    # CONTEÚDO & BLOG
    "Medium":           {"url": "https://medium.com/@{}", "categoria": "Blog"},
    "Wordpress":        {"url": "https://{}.wordpress.com", "categoria": "Blog"},
    "Blogger":          {"url": "https://{}.blogspot.com", "categoria": "Blog"},
    "Wattpad":          {"url": "https://www.wattpad.com/user/{}", "categoria": "Escrita"},
    "Substack":         {"url": "https://{}.substack.com", "categoria": "Newsletter"},
    "Hashnode":         {"url": "https://hashnode.com/@{}", "categoria": "Blog"},

    # PROFISSIONAL & NETWORKING
    "AngelList":        {"url": "https://angel.co/u/{}", "categoria": "Startups"},
    "Crunchbase":       {"url": "https://www.crunchbase.com/person/{}", "categoria": "Negócios"},
    "Fiverr":           {"url": "https://www.fiverr.com/{}", "categoria": "Freelance"},
    "Upwork":           {"url": "https://www.upwork.com/freelancers/~{}", "categoria": "Freelance"},
    "Freelancer":       {"url": "https://www.freelancer.com/u/{}", "categoria": "Freelance"},

    # VÍDEO & STREAMING
    "Vimeo":            {"url": "https://vimeo.com/{}", "categoria": "Vídeo"},
    "Dailymotion":      {"url": "https://www.dailymotion.com/{}", "categoria": "Vídeo"},
    "Rumble":           {"url": "https://rumble.com/user/{}", "categoria": "Vídeo"},
    "Kick":             {"url": "https://kick.com/{}", "categoria": "Streaming"},

    # FÓRUNS & COMUNIDADES
    "Quora":            {"url": "https://www.quora.com/profile/{}", "categoria": "Fórum"},
    "ProductHunt":      {"url": "https://www.producthunt.com/@{}", "categoria": "Tech"},
    "Indie Hackers":    {"url": "https://www.indiehackers.com/{}", "categoria": "Startups"},
    "Mastodon":         {"url": "https://mastodon.social/@{}", "categoria": "Social"},
    "Lemmy":            {"url": "https://lemmy.world/u/{}", "categoria": "Fórum"},

    # OUTROS
    "Gravatar":         {"url": "https://en.gravatar.com/{}", "categoria": "Avatar"},
    "Keybase":          {"url": "https://keybase.io/{}", "categoria": "Criptografia"},
    "About.me":         {"url": "https://about.me/{}", "categoria": "Perfil"},
    "Linktree":         {"url": "https://linktr.ee/{}", "categoria": "Links"},
    "Patreon":          {"url": "https://www.patreon.com/{}", "categoria": "Monetização"},
    "Ko-fi":            {"url": "https://ko-fi.com/{}", "categoria": "Monetização"},
    "BuyMeACoffee":     {"url": "https://www.buymeacoffee.com/{}", "categoria": "Monetização"},
    "Cashapp":          {"url": "https://cash.app/${}", "categoria": "Pagamentos"},
    "Venmo":            {"url": "https://account.venmo.com/u/{}", "categoria": "Pagamentos"},
    "Etsy":             {"url": "https://www.etsy.com/shop/{}", "categoria": "Comércio"},
    "Amazon":           {"url": "https://www.amazon.com/gp/profile/amzn1.account.{}", "categoria": "Comércio"},
    "Ebay":             {"url": "https://www.ebay.com/usr/{}", "categoria": "Comércio"},
    "Instructables":    {"url": "https://www.instructables.com/member/{}/", "categoria": "DIY"},
    "Letterboxd":       {"url": "https://letterboxd.com/{}/", "categoria": "Cinema"},
    "Goodreads":        {"url": "https://www.goodreads.com/{}", "categoria": "Livros"},
    "IMDb":             {"url": "https://www.imdb.com/user/{}/", "categoria": "Cinema"},
    "Strava":           {"url": "https://www.strava.com/athletes/{}", "categoria": "Desporto"},
    "Duolingo":         {"url": "https://www.duolingo.com/profile/{}", "categoria": "Educação"},
    "Codecademy":       {"url": "https://www.codecademy.com/profiles/{}", "categoria": "Educação"},
    "Coursera":         {"url": "https://www.coursera.org/user/{}", "categoria": "Educação"},
    "ResearchGate":     {"url": "https://www.researchgate.net/profile/{}", "categoria": "Académico"},
    "Academia.edu":     {"url": "https://independent.academia.edu/{}", "categoria": "Académico"},
    "Orcid":            {"url": "https://orcid.org/{}", "categoria": "Académico"},
    "Genius":           {"url": "https://genius.com/{}", "categoria": "Música"},
    "Myspace":          {"url": "https://myspace.com/{}", "categoria": "Social"},
    "VK":               {"url": "https://vk.com/{}", "categoria": "Social"},
    "WeHeartIt":        {"url": "https://weheartit.com/{}", "categoria": "Social"},
    "Clubhouse":        {"url": "https://www.clubhouse.com/@{}", "categoria": "Social"},
    "Foursquare":       {"url": "https://foursquare.com/{}", "categoria": "Local"},
    "Tripadvisor":      {"url": "https://www.tripadvisor.com/Profile/{}", "categoria": "Viagens"},
    "Airbnb":           {"url": "https://www.airbnb.com/users/show/{}", "categoria": "Viagens"},
    "Couchsurfing":     {"url": "https://www.couchsurfing.com/people/{}", "categoria": "Viagens"},
}

# ══════════════════════════════════════════════════════════════════════
# FUNÇÕES AUXILIARES
# ══════════════════════════════════════════════════════════════════════

def banner():
    print(f"""
{Cor.CIANO}{Cor.BOLD}
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
║         Atitude  ·  Orientação  ·  Força  ·  Resultado               ║
╚══════════════════════════════════════════════════════════════════════╝
{Cor.RESET}
{Cor.AMARELO}  MÓDULO 7 — USERNAME OSINT (Sherlock-like)
  Versão: {VERSION} | Uso exclusivo em ambientes autorizados
  Plataformas: {len(PLATAFORMAS)} | Threads: {MAX_THREADS} | Timeout: {TIMEOUT}s
{Cor.RESET}
""")

def separador(titulo=""):
    linha = "═" * 70
    if titulo:
        print(f"\n{Cor.CIANO}{linha}{Cor.RESET}")
        print(f"{Cor.BOLD}{Cor.AMARELO}  {titulo}{Cor.RESET}")
        print(f"{Cor.CIANO}{linha}{Cor.RESET}")
    else:
        print(f"{Cor.CIANO}{linha}{Cor.RESET}")

def verificar_url(plataforma, dados, username):
    """Verifica se o username existe numa plataforma."""
    url = dados["url"].format(username)
    categoria = dados["categoria"]
    resultado = {
        "plataforma": plataforma,
        "url": url,
        "categoria": categoria,
        "status": "DESCONHECIDO",
        "codigo_http": None,
        "tempo_resposta": None
    }

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
    }

    try:
        req = urllib.request.Request(url, headers=headers)
        inicio = time.time()
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
            fim = time.time()
            codigo = resp.getcode()
            resultado["codigo_http"] = codigo
            resultado["tempo_resposta"] = round((fim - inicio) * 1000)

            if codigo == 200:
                resultado["status"] = "ENCONTRADO"
            elif codigo in [301, 302, 303, 307, 308]:
                resultado["status"] = "REDIRECCIONADO"
            else:
                resultado["status"] = "NÃO ENCONTRADO"

    except urllib.error.HTTPError as e:
        resultado["codigo_http"] = e.code
        if e.code == 404:
            resultado["status"] = "NÃO ENCONTRADO"
        elif e.code == 403:
            resultado["status"] = "ACESSO NEGADO"
        elif e.code == 429:
            resultado["status"] = "RATE LIMITED"
        else:
            resultado["status"] = f"ERRO HTTP {e.code}"
    except urllib.error.URLError:
        resultado["status"] = "ERRO DE CONEXÃO"
    except Exception:
        resultado["status"] = "ERRO"

    return resultado

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 1 — PESQUISA DE USERNAME EM 100+ PLATAFORMAS
# ══════════════════════════════════════════════════════════════════════

def pesquisa_username():
    separador("FERRAMENTA 1 — PESQUISA DE USERNAME (Sherlock-like)")

    username = input(f"\n{Cor.AMARELO}  [?] Username a pesquisar: {Cor.RESET}").strip()
    if not username:
        print(f"{Cor.VERMELHO}  [!] Username inválido.{Cor.RESET}")
        return

    categorias_input = input(f"{Cor.AMARELO}  [?] Filtrar por categoria? (deixa vazio para todas): {Cor.RESET}").strip()

    plataformas_filtradas = {}
    if categorias_input:
        cats = [c.strip().lower() for c in categorias_input.split(",")]
        for nome, dados in PLATAFORMAS.items():
            if dados["categoria"].lower() in cats:
                plataformas_filtradas[nome] = dados
    else:
        plataformas_filtradas = PLATAFORMAS

    print(f"\n{Cor.CIANO}  [*] Pesquisando '{Cor.BOLD}{username}{Cor.RESET}{Cor.CIANO}' em {len(plataformas_filtradas)} plataformas...{Cor.RESET}")
    print(f"{Cor.CIANO}  [*] Threads activas: {MAX_THREADS} | Timeout: {TIMEOUT}s{Cor.RESET}\n")

    encontrados = []
    nao_encontrados = []
    erros = []
    total = len(plataformas_filtradas)
    concluidos = 0
    lock = threading.Lock()

    def tarefa(plataforma, dados):
        nonlocal concluidos
        resultado = verificar_url(plataforma, dados, username)
        with lock:
            concluidos += 1
            progresso = int((concluidos / total) * 40)
            barra = "█" * progresso + "░" * (40 - progresso)
            pct = int((concluidos / total) * 100)
            print(f"\r  [{barra}] {pct}% ({concluidos}/{total})", end="", flush=True)

            if resultado["status"] == "ENCONTRADO":
                encontrados.append(resultado)
            elif resultado["status"] in ["ERRO DE CONEXÃO", "ERRO", "RATE LIMITED"]:
                erros.append(resultado)
            else:
                nao_encontrados.append(resultado)
        return resultado

    inicio_total = time.time()
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        futures = {executor.submit(tarefa, p, d): p for p, d in plataformas_filtradas.items()}
        for future in as_completed(futures):
            future.result()

    fim_total = time.time()
    duracao = round(fim_total - inicio_total, 2)

    print(f"\n\n{Cor.VERDE}  [✓] Pesquisa concluída em {duracao}s{Cor.RESET}\n")

    # Resultados encontrados
    if encontrados:
        print(f"{Cor.VERDE}{Cor.BOLD}  ✅ PERFIS ENCONTRADOS ({len(encontrados)}):{Cor.RESET}")
        print(f"  {'─'*65}")
        encontrados_ordenados = sorted(encontrados, key=lambda x: x["categoria"])
        cat_actual = ""
        for r in encontrados_ordenados:
            if r["categoria"] != cat_actual:
                cat_actual = r["categoria"]
                print(f"\n  {Cor.AMARELO}  [{cat_actual}]{Cor.RESET}")
            tempo = f"{r['tempo_resposta']}ms" if r['tempo_resposta'] else "N/A"
            print(f"  {Cor.VERDE}  ✓ {r['plataforma']:<20}{Cor.RESET} {r['url']}")
            print(f"    {Cor.CIANO}    HTTP: {r['codigo_http']} | Tempo: {tempo}{Cor.RESET}")

    # Resumo
    print(f"\n{Cor.CIANO}  {'═'*65}{Cor.RESET}")
    print(f"  {Cor.BOLD}RESUMO DA PESQUISA:{Cor.RESET}")
    print(f"  {Cor.VERDE}  Encontrados   : {len(encontrados)}{Cor.RESET}")
    print(f"  {Cor.VERMELHO}  Não encontrado: {len(nao_encontrados)}{Cor.RESET}")
    print(f"  {Cor.AMARELO}  Erros/Timeout : {len(erros)}{Cor.RESET}")
    print(f"  {Cor.CIANO}  Tempo total   : {duracao}s{Cor.RESET}")

    return {"username": username, "encontrados": encontrados, "nao_encontrados": nao_encontrados, "erros": erros}

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 2 — RELATÓRIO DETALHADO
# ══════════════════════════════════════════════════════════════════════

def gerar_relatorio(dados_pesquisa):
    separador("FERRAMENTA 2 — RELATÓRIO DETALHADO")

    if not dados_pesquisa or not dados_pesquisa.get("encontrados"):
        print(f"\n{Cor.VERMELHO}  [!] Nenhum dado disponível. Execute a Ferramenta 1 primeiro.{Cor.RESET}")
        return

    username = dados_pesquisa["username"]
    encontrados = dados_pesquisa["encontrados"]

    print(f"\n{Cor.AMARELO}  RELATÓRIO OSINT — USERNAME: {username}{Cor.RESET}")
    print(f"  Data/Hora: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}")
    print(f"  Total de perfis encontrados: {len(encontrados)}")
    print()

    # Agrupar por categoria
    categorias = {}
    for r in encontrados:
        cat = r["categoria"]
        if cat not in categorias:
            categorias[cat] = []
        categorias[cat].append(r)

    for cat, perfis in sorted(categorias.items()):
        print(f"\n  {Cor.CIANO}┌─ {cat.upper()} ({len(perfis)} perfis){Cor.RESET}")
        for p in perfis:
            tempo = f"{p['tempo_resposta']}ms" if p['tempo_resposta'] else "N/A"
            print(f"  {Cor.CIANO}│{Cor.RESET}  🔗 {Cor.VERDE}{p['plataforma']}{Cor.RESET}")
            print(f"  {Cor.CIANO}│{Cor.RESET}     URL    : {p['url']}")
            print(f"  {Cor.CIANO}│{Cor.RESET}     Status : HTTP {p['codigo_http']} | {tempo}")
        print(f"  {Cor.CIANO}└{'─'*50}{Cor.RESET}")

    # Estatísticas
    tempos = [r["tempo_resposta"] for r in encontrados if r["tempo_resposta"]]
    if tempos:
        print(f"\n  {Cor.AMARELO}ESTATÍSTICAS DE RESPOSTA:{Cor.RESET}")
        print(f"  Mais rápido : {min(tempos)}ms")
        print(f"  Mais lento  : {max(tempos)}ms")
        print(f"  Média       : {round(sum(tempos)/len(tempos))}ms")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 3 — EXPORTAÇÃO TXT E CSV
# ══════════════════════════════════════════════════════════════════════

def exportar_resultados(dados_pesquisa):
    separador("FERRAMENTA 3 — EXPORTAÇÃO DE RESULTADOS")

    if not dados_pesquisa:
        print(f"\n{Cor.VERMELHO}  [!] Nenhum dado disponível. Execute a Ferramenta 1 primeiro.{Cor.RESET}")
        return

    username = dados_pesquisa["username"]
    encontrados = dados_pesquisa["encontrados"]
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    print(f"\n  [1] Exportar para TXT")
    print(f"  [2] Exportar para CSV")
    print(f"  [3] Exportar para JSON")
    print(f"  [4] Exportar tudo")
    escolha = input(f"\n{Cor.AMARELO}  [?] Escolhe uma opção: {Cor.RESET}").strip()

    # TXT
    if escolha in ["1", "4"]:
        nome_txt = f"AOFR_OSINT_{username}_{timestamp}.txt"
        with open(nome_txt, "w", encoding="utf-8") as f:
            f.write("═" * 70 + "\n")
            f.write("  AOFR TECH — USERNAME OSINT REPORT\n")
            f.write(f"  Username  : {username}\n")
            f.write(f"  Data/Hora : {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}\n")
            f.write(f"  Encontrados: {len(encontrados)}\n")
            f.write("═" * 70 + "\n\n")
            for r in encontrados:
                f.write(f"[{r['categoria']}] {r['plataforma']}\n")
                f.write(f"  URL   : {r['url']}\n")
                f.write(f"  HTTP  : {r['codigo_http']} | {r['tempo_resposta']}ms\n\n")
            f.write("\n═" * 70 + "\n")
            f.write("  AOFR TECH © 2025 — Uso exclusivo em ambientes autorizados\n")
        print(f"\n{Cor.VERDE}  [✓] TXT exportado: {nome_txt}{Cor.RESET}")

    # CSV
    if escolha in ["2", "4"]:
        nome_csv = f"AOFR_OSINT_{username}_{timestamp}.csv"
        with open(nome_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Plataforma", "Categoria", "URL", "HTTP Status", "Tempo (ms)"])
            for r in encontrados:
                writer.writerow([r["plataforma"], r["categoria"], r["url"], r["codigo_http"], r["tempo_resposta"]])
        print(f"{Cor.VERDE}  [✓] CSV exportado: {nome_csv}{Cor.RESET}")

    # JSON
    if escolha in ["3", "4"]:
        nome_json = f"AOFR_OSINT_{username}_{timestamp}.json"
        relatorio = {
            "aofr_tech": "Username OSINT Report",
            "username": username,
            "data_hora": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            "total_encontrados": len(encontrados),
            "perfis": encontrados
        }
        with open(nome_json, "w", encoding="utf-8") as f:
            json.dump(relatorio, f, ensure_ascii=False, indent=2)
        print(f"{Cor.VERDE}  [✓] JSON exportado: {nome_json}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 4 — VERIFICAÇÃO DE DISPONIBILIDADE
# ══════════════════════════════════════════════════════════════════════

def verificar_disponibilidade():
    separador("FERRAMENTA 4 — VERIFICAÇÃO DE DISPONIBILIDADE DE USERNAME")

    username = input(f"\n{Cor.AMARELO}  [?] Username a verificar: {Cor.RESET}").strip()
    if not username:
        print(f"{Cor.VERMELHO}  [!] Username inválido.{Cor.RESET}")
        return

    # Plataformas mais importantes para verificar disponibilidade
    plataformas_principais = {
        k: v for k, v in PLATAFORMAS.items()
        if k in ["GitHub", "Twitter/X", "Instagram", "LinkedIn", "TikTok",
                 "YouTube", "Reddit", "Twitch", "Pinterest", "Telegram",
                 "Medium", "Dev.to", "Codepen", "GitLab", "Behance",
                 "Dribbble", "SoundCloud", "Spotify", "Steam", "Keybase"]
    }

    print(f"\n{Cor.CIANO}  [*] Verificando disponibilidade de '{username}' nas principais plataformas...{Cor.RESET}\n")

    disponivel = []
    indisponivel = []

    for plataforma, dados in plataformas_principais.items():
        resultado = verificar_url(plataforma, dados, username)
        url = dados["url"].format(username)

        if resultado["status"] == "ENCONTRADO":
            indisponivel.append(plataforma)
            print(f"  {Cor.VERMELHO}  ✗ OCUPADO    {plataforma:<20}{Cor.RESET} {url}")
        elif resultado["status"] == "NÃO ENCONTRADO":
            disponivel.append(plataforma)
            print(f"  {Cor.VERDE}  ✓ DISPONÍVEL {plataforma:<20}{Cor.RESET} {url}")
        else:
            print(f"  {Cor.AMARELO}  ? INDEFINIDO {plataforma:<20}{Cor.RESET} [{resultado['status']}]")

    print(f"\n{Cor.CIANO}  {'═'*65}{Cor.RESET}")
    print(f"  {Cor.VERDE}  Disponível em  : {len(disponivel)} plataformas{Cor.RESET}")
    print(f"  {Cor.VERMELHO}  Indisponível em: {len(indisponivel)} plataformas{Cor.RESET}")

    if disponivel:
        print(f"\n  {Cor.VERDE}  Podes registar '{username}' em:{Cor.RESET}")
        for p in disponivel:
            print(f"  {Cor.VERDE}    → {p}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 5 — ANÁLISE DE PERFIL E METADADOS HTTP
# ══════════════════════════════════════════════════════════════════════

def analise_perfil_http():
    separador("FERRAMENTA 5 — ANÁLISE DE PERFIL & METADADOS HTTP")

    url = input(f"\n{Cor.AMARELO}  [?] URL do perfil a analisar: {Cor.RESET}").strip()
    if not url.startswith("http"):
        url = "https://" + url

    print(f"\n{Cor.CIANO}  [*] Analisando: {url}{Cor.RESET}\n")

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    headers_req = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    try:
        req = urllib.request.Request(url, headers=headers_req)
        inicio = time.time()
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
            fim = time.time()
            duracao = round((fim - inicio) * 1000)
            codigo = resp.getcode()
            headers_resp = dict(resp.headers)
            conteudo = resp.read(5000).decode("utf-8", errors="ignore")

        print(f"  {Cor.VERDE}[✓] Resposta recebida em {duracao}ms{Cor.RESET}\n")

        # Informações básicas
        print(f"  {Cor.AMARELO}INFORMAÇÕES BÁSICAS:{Cor.RESET}")
        print(f"  {'─'*50}")
        print(f"  HTTP Status  : {codigo}")
        print(f"  Tempo        : {duracao}ms")
        print(f"  URL          : {url}")

        # Headers relevantes
        print(f"\n  {Cor.AMARELO}HEADERS HTTP RELEVANTES:{Cor.RESET}")
        print(f"  {'─'*50}")
        headers_importantes = [
            "Server", "X-Powered-By", "Content-Type", "X-Frame-Options",
            "Content-Security-Policy", "X-Content-Type-Options",
            "Strict-Transport-Security", "Set-Cookie", "Location",
            "X-Generator", "X-Application-Context", "Via", "CF-Ray"
        ]
        for h in headers_importantes:
            valor = headers_resp.get(h, headers_resp.get(h.lower()))
            if valor:
                if h == "Set-Cookie":
                    valor = valor[:80] + "..." if len(valor) > 80 else valor
                print(f"  {Cor.CIANO}{h:<35}{Cor.RESET}: {valor}")

        # Análise do conteúdo
        print(f"\n  {Cor.AMARELO}ANÁLISE DE CONTEÚDO:{Cor.RESET}")
        print(f"  {'─'*50}")

        indicadores = {
            "og:title":         "Open Graph Title (título do perfil)",
            "og:description":   "Open Graph Description",
            "og:image":         "Foto de perfil (OG Image)",
            "og:url":           "URL canónica",
            "twitter:card":     "Twitter Card",
            "profile:username": "Username declarado",
            "canonical":        "URL Canónica",
            "robots":           "Directiva de robots",
        }

        for chave, descricao in indicadores.items():
            if chave.lower() in conteudo.lower():
                inicio_idx = conteudo.lower().find(chave.lower())
                trecho = conteudo[inicio_idx:inicio_idx+150]
                print(f"  {Cor.VERDE}  ✓ {descricao}{Cor.RESET}")
                print(f"    {Cor.CIANO}{trecho[:100]}...{Cor.RESET}")

        # Tecnologias detectadas
        print(f"\n  {Cor.AMARELO}TECNOLOGIAS DETECTADAS:{Cor.RESET}")
        print(f"  {'─'*50}")
        tecnologias = {
            "React":      ["react", "__NEXT_DATA__", "reactroot"],
            "Next.js":    ["__NEXT_DATA__", "_next/static"],
            "Vue.js":     ["vue", "__vue"],
            "Angular":    ["ng-version", "angular"],
            "WordPress":  ["wp-content", "wp-includes"],
            "Laravel":    ["laravel", "XSRF-TOKEN"],
            "Django":     ["csrfmiddlewaretoken", "django"],
            "Bootstrap":  ["bootstrap"],
            "jQuery":     ["jquery"],
            "Cloudflare": ["CF-Ray", "cloudflare"],
        }

        for tech, indicadores_tech in tecnologias.items():
            detectado = any(ind.lower() in conteudo.lower() or ind in str(headers_resp) for ind in indicadores_tech)
            if detectado:
                print(f"  {Cor.VERDE}  ✓ {tech} detectado{Cor.RESET}")

    except urllib.error.HTTPError as e:
        print(f"  {Cor.VERMELHO}  [!] Erro HTTP {e.code}: {e.reason}{Cor.RESET}")
    except Exception as e:
        print(f"  {Cor.VERMELHO}  [!] Erro: {str(e)}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# MENU PRINCIPAL
# ══════════════════════════════════════════════════════════════════════

def menu_principal():
    banner()
    dados_pesquisa = None

    while True:
        separador("MENU PRINCIPAL")
        print(f"""
  {Cor.VERDE}[1]{Cor.RESET} Pesquisa de Username em {len(PLATAFORMAS)}+ Plataformas  {Cor.CIANO}(Sherlock-like){Cor.RESET}
  {Cor.VERDE}[2]{Cor.RESET} Relatório Detalhado de Resultados
  {Cor.VERDE}[3]{Cor.RESET} Exportar Resultados (TXT / CSV / JSON)
  {Cor.VERDE}[4]{Cor.RESET} Verificação de Disponibilidade de Username
  {Cor.VERDE}[5]{Cor.RESET} Análise de Perfil & Metadados HTTP
  {Cor.VERMELHO}[0]{Cor.RESET} Sair
        """)

        opcao = input(f"{Cor.AMARELO}  [?] Escolhe uma ferramenta: {Cor.RESET}").strip()

        if opcao == "1":
            dados_pesquisa = pesquisa_username()
        elif opcao == "2":
            gerar_relatorio(dados_pesquisa)
        elif opcao == "3":
            exportar_resultados(dados_pesquisa)
        elif opcao == "4":
            verificar_disponibilidade()
        elif opcao == "5":
            analise_perfil_http()
        elif opcao == "0":
            print(f"\n{Cor.CIANO}  AOFR TECH — Atitude · Orientação · Força · Resultado{Cor.RESET}")
            print(f"  {Cor.AMARELO}Alfredo Ociola Francisco Romano © 2025{Cor.RESET}\n")
            sys.exit(0)
        else:
            print(f"\n{Cor.VERMELHO}  [!] Opção inválida.{Cor.RESET}")

        input(f"\n{Cor.AMARELO}  [Enter] para continuar...{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# EXECUÇÃO
# ══════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    try:
        menu_principal()
    except KeyboardInterrupt:
        print(f"\n\n{Cor.AMARELO}  [!] Interrompido pelo utilizador.{Cor.RESET}")
        print(f"  {Cor.CIANO}AOFR TECH © 2025{Cor.RESET}\n")
        sys.exit(0)
