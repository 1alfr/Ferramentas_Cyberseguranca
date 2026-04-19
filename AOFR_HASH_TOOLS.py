#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
║         Atitude  ·  Orientação  ·  Força  ·  Resultado               ║
║          Autor: Alfredo Ociola Francisco Romano                       ║
╚══════════════════════════════════════════════════════════════════════╝

  MÓDULO 9 — HASH TOOLS
  Ficheiro: AOFR_HASH_TOOLS.py
  Versão: 1.0.0

  FERRAMENTAS:
  ├─ Ferramenta 1 │ Gerador de Hashes (MD5, SHA1, SHA256, SHA512, etc.)
  ├─ Ferramenta 2 │ Identificador de tipo de hash
  ├─ Ferramenta 3 │ Quebrador de hash por dicionário
  ├─ Ferramenta 4 │ Quebrador de hash por força bruta
  └─ Ferramenta 5 │ Verificador de integridade de ficheiros

  Dependências │ Biblioteca padrão Python 3.8+
"""

import hashlib
import hmac
import os
import sys
import time
import string
import itertools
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

# Padrões de identificação de hashes
PADROES_HASH = {
    32:  ["MD5", "NTLM", "LM"],
    40:  ["SHA1", "MySQL 4.x"],
    56:  ["SHA224", "SHA3-224"],
    64:  ["SHA256", "SHA3-256", "BLAKE2s"],
    96:  ["SHA384", "SHA3-384"],
    128: ["SHA512", "SHA3-512", "BLAKE2b", "Whirlpool"],
    60:  ["bcrypt"],
    34:  ["MD5(Unix)"],
    13:  ["DES(Unix)"],
}

# Dicionário básico integrado para testes
DICIONARIO_BASICO = [
    "123456", "password", "123456789", "12345678", "12345",
    "1234567", "admin", "letmein", "welcome", "monkey",
    "dragon", "master", "abc123", "111111", "qwerty",
    "password1", "iloveyou", "sunshine", "princess", "admin123",
    "login", "solo", "passw0rd", "starwars", "shadow",
    "superman", "michael", "football", "baseball", "batman",
    "trustno1", "hello", "charlie", "donald", "password123",
    "qwerty123", "iloveyou1", "1234", "test", "123",
    "root", "toor", "alpine", "raspberry", "kali",
    "angola", "luanda", "africa", "aofr", "aofr2025",
    "alfredo", "romano", "kitpay", "laravel", "python",
    "cyber", "hacker", "security", "pentest", "osint",
]

def banner():
    print(f"""
{Cor.CIANO}{Cor.BOLD}
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
╚══════════════════════════════════════════════════════════════════════╝
{Cor.RESET}
{Cor.AMARELO}  MÓDULO 9 — HASH TOOLS | Versão {VERSION}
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

def calcular_hash(texto, algoritmo):
    """Calcula hash de um texto com o algoritmo especificado."""
    try:
        if algoritmo == "md5":
            return hashlib.md5(texto.encode()).hexdigest()
        elif algoritmo == "sha1":
            return hashlib.sha1(texto.encode()).hexdigest()
        elif algoritmo == "sha224":
            return hashlib.sha224(texto.encode()).hexdigest()
        elif algoritmo == "sha256":
            return hashlib.sha256(texto.encode()).hexdigest()
        elif algoritmo == "sha384":
            return hashlib.sha384(texto.encode()).hexdigest()
        elif algoritmo == "sha512":
            return hashlib.sha512(texto.encode()).hexdigest()
        elif algoritmo == "sha3_256":
            return hashlib.sha3_256(texto.encode()).hexdigest()
        elif algoritmo == "sha3_512":
            return hashlib.sha3_512(texto.encode()).hexdigest()
        elif algoritmo == "blake2b":
            return hashlib.blake2b(texto.encode()).hexdigest()
        elif algoritmo == "blake2s":
            return hashlib.blake2s(texto.encode()).hexdigest()
        else:
            return None
    except Exception as e:
        return None

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 1 — GERADOR DE HASHES
# ══════════════════════════════════════════════════════════════════════

def gerar_hashes():
    separador("FERRAMENTA 1 — GERADOR DE HASHES")

    print(f"""
  {Cor.AMARELO}Modos disponíveis:{Cor.RESET}
  [1] Hash de texto
  [2] Hash de ficheiro
  [3] Hash com HMAC (autenticação)
    """)
    modo = input(f"{Cor.AMARELO}  [?] Modo: {Cor.RESET}").strip()

    if modo == "1":
        texto = input(f"\n{Cor.AMARELO}  [?] Texto a fazer hash: {Cor.RESET}")
        if not texto:
            print(f"{Cor.VERMELHO}  [!] Texto vazio.{Cor.RESET}")
            return

        print(f"\n{Cor.CIANO}  [*] Calculando hashes para: '{texto}'{Cor.RESET}\n")
        print(f"  {'─'*65}")

        algoritmos = [
            ("MD5",       "md5"),
            ("SHA-1",     "sha1"),
            ("SHA-224",   "sha224"),
            ("SHA-256",   "sha256"),
            ("SHA-384",   "sha384"),
            ("SHA-512",   "sha512"),
            ("SHA3-256",  "sha3_256"),
            ("SHA3-512",  "sha3_512"),
            ("BLAKE2b",   "blake2b"),
            ("BLAKE2s",   "blake2s"),
        ]

        resultados = {}
        for nome, alg in algoritmos:
            h = calcular_hash(texto, alg)
            if h:
                resultados[nome] = h
                print(f"  {Cor.VERDE}{nome:<12}{Cor.RESET}: {h}")

        # Guardar
        guardar = input(f"\n{Cor.AMARELO}  [?] Guardar resultados? (s/n): {Cor.RESET}").strip().lower()
        if guardar == "s":
            nome_f = f"AOFR_HASHES_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            with open(nome_f, "w") as f:
                f.write(f"AOFR TECH — Hash Generator\n")
                f.write(f"Texto: {texto}\n")
                f.write(f"Data : {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}\n\n")
                for nome_alg, valor in resultados.items():
                    f.write(f"{nome_alg:<12}: {valor}\n")
            print(f"  {Cor.VERDE}  [✓] Guardado: {nome_f}{Cor.RESET}")

    elif modo == "2":
        caminho = input(f"\n{Cor.AMARELO}  [?] Caminho do ficheiro: {Cor.RESET}").strip()
        if not os.path.exists(caminho):
            print(f"{Cor.VERMELHO}  [!] Ficheiro não encontrado.{Cor.RESET}")
            return

        tamanho = os.path.getsize(caminho)
        print(f"\n{Cor.CIANO}  [*] Ficheiro: {caminho} ({tamanho} bytes){Cor.RESET}\n")

        algoritmos_ficheiro = ["md5", "sha1", "sha256", "sha512"]
        nomes = ["MD5", "SHA-1", "SHA-256", "SHA-512"]

        for nome, alg in zip(nomes, algoritmos_ficheiro):
            try:
                h = hashlib.new(alg)
                with open(caminho, "rb") as f:
                    for chunk in iter(lambda: f.read(8192), b""):
                        h.update(chunk)
                print(f"  {Cor.VERDE}{nome:<12}{Cor.RESET}: {h.hexdigest()}")
            except Exception as e:
                print(f"  {Cor.VERMELHO}{nome:<12}: Erro — {e}{Cor.RESET}")

    elif modo == "3":
        texto = input(f"\n{Cor.AMARELO}  [?] Mensagem: {Cor.RESET}")
        chave = input(f"{Cor.AMARELO}  [?] Chave secreta: {Cor.RESET}")

        print(f"\n{Cor.CIANO}  [*] Calculando HMAC...{Cor.RESET}\n")
        for alg in ["sha256", "sha512", "sha1"]:
            h = hmac.new(chave.encode(), texto.encode(), alg.upper().replace("-", ""))
            print(f"  {Cor.VERDE}HMAC-{alg.upper():<8}{Cor.RESET}: {h.hexdigest()}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 2 — IDENTIFICADOR DE HASH
# ══════════════════════════════════════════════════════════════════════

def identificar_hash():
    separador("FERRAMENTA 2 — IDENTIFICADOR DE TIPO DE HASH")

    hash_input = input(f"\n{Cor.AMARELO}  [?] Hash a identificar: {Cor.RESET}").strip()
    if not hash_input:
        return

    comprimento = len(hash_input)
    print(f"\n{Cor.CIANO}  [*] Analisando hash: {hash_input[:30]}...{Cor.RESET}")
    print(f"  Comprimento: {comprimento} caracteres\n")

    # Verificar se é hexadecimal
    eh_hex = all(c in string.hexdigits for c in hash_input)
    # Verificar se é base64
    eh_base64 = all(c in string.ascii_letters + string.digits + "+/=" for c in hash_input)
    # Verificar bcrypt
    eh_bcrypt = hash_input.startswith("$2") and len(hash_input) == 60

    print(f"  {Cor.AMARELO}ANÁLISE DO HASH:{Cor.RESET}")
    print(f"  {'─'*55}")
    print(f"  Hexadecimal : {'✓ SIM' if eh_hex else '✗ NÃO'}")
    print(f"  Base64      : {'✓ SIM' if eh_base64 and not eh_hex else '✗ NÃO'}")
    print(f"  bcrypt      : {'✓ SIM' if eh_bcrypt else '✗ NÃO'}")

    print(f"\n  {Cor.AMARELO}TIPOS PROVÁVEIS:{Cor.RESET}")
    print(f"  {'─'*55}")

    encontrado = False
    if eh_bcrypt:
        print(f"  {Cor.VERDE}  → bcrypt (muito seguro, salt integrado){Cor.RESET}")
        encontrado = True
    elif hash_input.startswith("$1$"):
        print(f"  {Cor.VERDE}  → MD5(Unix/Crypt){Cor.RESET}")
        encontrado = True
    elif hash_input.startswith("$5$"):
        print(f"  {Cor.VERDE}  → SHA-256(Unix/Crypt){Cor.RESET}")
        encontrado = True
    elif hash_input.startswith("$6$"):
        print(f"  {Cor.VERDE}  → SHA-512(Unix/Crypt){Cor.RESET}")
        encontrado = True

    if comprimento in PADROES_HASH:
        tipos = PADROES_HASH[comprimento]
        for tipo in tipos:
            print(f"  {Cor.VERDE}  → {tipo} ({comprimento} chars){Cor.RESET}")
        encontrado = True

    if not encontrado:
        print(f"  {Cor.AMARELO}  ? Tipo não reconhecido (comprimento: {comprimento}){Cor.RESET}")

    # Dicas de segurança
    print(f"\n  {Cor.AMARELO}AVALIAÇÃO DE SEGURANÇA:{Cor.RESET}")
    print(f"  {'─'*55}")
    if eh_bcrypt or hash_input.startswith("$6$"):
        print(f"  {Cor.VERDE}  ✓ Hash seguro — difícil de quebrar{Cor.RESET}")
    elif comprimento == 32:
        print(f"  {Cor.VERMELHO}  ⚠ MD5 — considerado INSEGURO para passwords{Cor.RESET}")
    elif comprimento == 40:
        print(f"  {Cor.AMARELO}  ⚠ SHA1 — fraco para passwords modernas{Cor.RESET}")
    elif comprimento == 64:
        print(f"  {Cor.VERDE}  ✓ SHA-256 — aceitável com salt{Cor.RESET}")
    elif comprimento == 128:
        print(f"  {Cor.VERDE}  ✓ SHA-512 — bom com salt{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 3 — QUEBRADOR POR DICIONÁRIO
# ══════════════════════════════════════════════════════════════════════

def quebrar_dicionario():
    separador("FERRAMENTA 3 — QUEBRADOR DE HASH POR DICIONÁRIO")

    hash_alvo = input(f"\n{Cor.AMARELO}  [?] Hash a quebrar: {Cor.RESET}").strip().lower()
    if not hash_alvo:
        return

    comprimento = len(hash_alvo)
    algoritmos_possiveis = PADROES_HASH.get(comprimento, ["md5", "sha1", "sha256"])

    print(f"\n  Algoritmos a tentar: {', '.join(algoritmos_possiveis)}")
    print(f"\n  {Cor.AMARELO}Fonte do dicionário:{Cor.RESET}")
    print(f"  [1] Dicionário básico integrado ({len(DICIONARIO_BASICO)} palavras)")
    print(f"  [2] Ficheiro externo")

    fonte = input(f"\n{Cor.AMARELO}  [?] Escolha: {Cor.RESET}").strip()

    palavras = []
    if fonte == "1":
        palavras = DICIONARIO_BASICO
    elif fonte == "2":
        caminho = input(f"{Cor.AMARELO}  [?] Caminho do ficheiro: {Cor.RESET}").strip()
        if os.path.exists(caminho):
            with open(caminho, "r", encoding="utf-8", errors="ignore") as f:
                palavras = [linha.strip() for linha in f if linha.strip()]
            print(f"  {Cor.VERDE}  [✓] {len(palavras)} palavras carregadas{Cor.RESET}")
        else:
            print(f"  {Cor.VERMELHO}  [!] Ficheiro não encontrado.{Cor.RESET}")
            return
    else:
        return

    print(f"\n{Cor.CIANO}  [*] A atacar hash: {hash_alvo[:32]}...{Cor.RESET}")
    print(f"  [*] Palavras: {len(palavras)} | Algoritmos: {len(algoritmos_possiveis)}\n")

    inicio = time.time()
    tentativas = 0
    encontrado = False

    mapa_algoritmos = {
        "MD5":    "md5",
        "SHA1":   "sha1",
        "SHA256": "sha256",
        "SHA512": "sha512",
        "NTLM":   "md5",
    }

    algoritmos_testar = []
    for a in algoritmos_possiveis:
        alg_lower = a.lower().replace("-", "")
        if alg_lower in ["md5", "sha1", "sha224", "sha256", "sha384", "sha512",
                          "sha3_256", "sha3_512", "blake2b", "blake2s"]:
            algoritmos_testar.append(alg_lower)

    if not algoritmos_testar:
        algoritmos_testar = ["md5", "sha1", "sha256", "sha512"]

    for palavra in palavras:
        tentativas += 1

        # Mostrar progresso a cada 1000
        if tentativas % 1000 == 0:
            decorrido = time.time() - inicio
            vel = tentativas / decorrido if decorrido > 0 else 0
            print(f"\r  {Cor.CIANO}[*] {tentativas}/{len(palavras)} | {vel:.0f} h/s{Cor.RESET}", end="")

        for alg in algoritmos_testar:
            h = calcular_hash(palavra, alg)
            if h == hash_alvo:
                decorrido = time.time() - inicio
                print(f"\n\n  {Cor.VERDE}{Cor.BOLD}  ✅ HASH QUEBRADO!{Cor.RESET}")
                print(f"  {Cor.VERDE}  Palavra    : {palavra}{Cor.RESET}")
                print(f"  {Cor.VERDE}  Algoritmo  : {alg.upper()}{Cor.RESET}")
                print(f"  {Cor.VERDE}  Hash       : {hash_alvo}{Cor.RESET}")
                print(f"  {Cor.VERDE}  Tentativas : {tentativas}{Cor.RESET}")
                print(f"  {Cor.VERDE}  Tempo      : {decorrido:.2f}s{Cor.RESET}")
                encontrado = True
                break
        if encontrado:
            break

    if not encontrado:
        decorrido = time.time() - inicio
        print(f"\n\n  {Cor.VERMELHO}  ✗ Hash não quebrado com este dicionário{Cor.RESET}")
        print(f"  Tentativas: {tentativas} | Tempo: {decorrido:.2f}s")
        print(f"  {Cor.AMARELO}  Dica: Tenta um dicionário maior (ex: rockyou.txt){Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 4 — FORÇA BRUTA
# ══════════════════════════════════════════════════════════════════════

def forca_bruta():
    separador("FERRAMENTA 4 — QUEBRADOR DE HASH POR FORÇA BRUTA")

    print(f"""
  {Cor.AMARELO}⚠ AVISO:{Cor.RESET} Força bruta é muito lento para passwords longas.
  Recomendado apenas para passwords até 5-6 caracteres.
    """)

    hash_alvo = input(f"{Cor.AMARELO}  [?] Hash a quebrar: {Cor.RESET}").strip().lower()
    if not hash_alvo:
        return

    print(f"\n  {Cor.AMARELO}Algoritmo:{Cor.RESET}")
    print(f"  [1] MD5  [2] SHA1  [3] SHA256")
    alg_escolha = input(f"\n{Cor.AMARELO}  [?] Algoritmo: {Cor.RESET}").strip()
    alg_map = {"1": "md5", "2": "sha1", "3": "sha256"}
    algoritmo = alg_map.get(alg_escolha, "md5")

    print(f"\n  {Cor.AMARELO}Charset:{Cor.RESET}")
    print(f"  [1] Só números (0-9)")
    print(f"  [2] Letras minúsculas (a-z)")
    print(f"  [3] Letras + números")
    print(f"  [4] Alfanumérico + símbolos básicos")
    charset_escolha = input(f"\n{Cor.AMARELO}  [?] Charset: {Cor.RESET}").strip()

    charsets = {
        "1": string.digits,
        "2": string.ascii_lowercase,
        "3": string.ascii_lowercase + string.digits,
        "4": string.ascii_lowercase + string.digits + "!@#$%&*",
    }
    charset = charsets.get(charset_escolha, string.digits)

    comp_max = int(input(f"{Cor.AMARELO}  [?] Comprimento máximo (1-6): {Cor.RESET}").strip() or "4")
    comp_max = min(comp_max, 6)

    print(f"\n{Cor.CIANO}  [*] Iniciando força bruta...{Cor.RESET}")
    print(f"  Algoritmo: {algoritmo.upper()} | Charset: {len(charset)} chars | Max: {comp_max}\n")

    inicio = time.time()
    tentativas = 0
    encontrado = False

    for comprimento in range(1, comp_max + 1):
        if encontrado:
            break
        print(f"  {Cor.AMARELO}[*] Comprimento {comprimento}...{Cor.RESET}")
        for combinacao in itertools.product(charset, repeat=comprimento):
            palavra = "".join(combinacao)
            tentativas += 1

            if tentativas % 50000 == 0:
                decorrido = time.time() - inicio
                vel = tentativas / decorrido if decorrido > 0 else 0
                print(f"\r  {Cor.CIANO}[*] {tentativas:,} tentativas | {vel:,.0f} h/s | '{palavra}'{Cor.RESET}", end="")

            h = calcular_hash(palavra, algoritmo)
            if h == hash_alvo:
                decorrido = time.time() - inicio
                print(f"\n\n  {Cor.VERDE}{Cor.BOLD}  ✅ HASH QUEBRADO!{Cor.RESET}")
                print(f"  {Cor.VERDE}  Palavra    : {palavra}{Cor.RESET}")
                print(f"  {Cor.VERDE}  Algoritmo  : {algoritmo.upper()}{Cor.RESET}")
                print(f"  {Cor.VERDE}  Tentativas : {tentativas:,}{Cor.RESET}")
                print(f"  {Cor.VERDE}  Tempo      : {time.time()-inicio:.2f}s{Cor.RESET}")
                encontrado = True
                break

    if not encontrado:
        print(f"\n\n  {Cor.VERMELHO}  ✗ Hash não quebrado{Cor.RESET}")
        print(f"  Tentativas: {tentativas:,} | Tempo: {time.time()-inicio:.2f}s")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 5 — VERIFICADOR DE INTEGRIDADE
# ══════════════════════════════════════════════════════════════════════

def verificar_integridade():
    separador("FERRAMENTA 5 — VERIFICADOR DE INTEGRIDADE DE FICHEIROS")

    print(f"""
  {Cor.AMARELO}Modos:{Cor.RESET}
  [1] Calcular e guardar baseline de uma pasta
  [2] Verificar integridade contra baseline guardada
  [3] Comparar hash de dois ficheiros
    """)
    modo = input(f"{Cor.AMARELO}  [?] Modo: {Cor.RESET}").strip()

    if modo == "1":
        pasta = input(f"\n{Cor.AMARELO}  [?] Pasta a auditar: {Cor.RESET}").strip()
        if not os.path.isdir(pasta):
            print(f"{Cor.VERMELHO}  [!] Pasta inválida.{Cor.RESET}")
            return

        baseline = {}
        total = 0
        print(f"\n{Cor.CIANO}  [*] A calcular hashes...{Cor.RESET}\n")

        for raiz, _, ficheiros in os.walk(pasta):
            for ficheiro in ficheiros:
                caminho_completo = os.path.join(raiz, ficheiro)
                try:
                    h = hashlib.sha256()
                    with open(caminho_completo, "rb") as f:
                        for chunk in iter(lambda: f.read(8192), b""):
                            h.update(chunk)
                    hash_val = h.hexdigest()
                    tamanho = os.path.getsize(caminho_completo)
                    mtime = os.path.getmtime(caminho_completo)
                    baseline[caminho_completo] = {
                        "sha256": hash_val,
                        "tamanho": tamanho,
                        "mtime": mtime
                    }
                    total += 1
                    print(f"\r  {Cor.VERDE}[✓] {total} ficheiros processados{Cor.RESET}", end="")
                except Exception as e:
                    baseline[caminho_completo] = {"erro": str(e)}

        nome_baseline = f"AOFR_BASELINE_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        import json
        with open(nome_baseline, "w") as f:
            json.dump(baseline, f, indent=2)

        print(f"\n\n  {Cor.VERDE}  [✓] Baseline guardada: {nome_baseline}{Cor.RESET}")
        print(f"  {Cor.VERDE}  [✓] {total} ficheiros indexados{Cor.RESET}")

    elif modo == "2":
        import json
        baseline_ficheiro = input(f"\n{Cor.AMARELO}  [?] Ficheiro de baseline (.json): {Cor.RESET}").strip()
        if not os.path.exists(baseline_ficheiro):
            print(f"{Cor.VERMELHO}  [!] Baseline não encontrada.{Cor.RESET}")
            return

        with open(baseline_ficheiro) as f:
            baseline = json.load(f)

        print(f"\n{Cor.CIANO}  [*] A verificar integridade...{Cor.RESET}\n")

        modificados = []
        eliminados = []
        novos = []

        for caminho, dados in baseline.items():
            if not os.path.exists(caminho):
                eliminados.append(caminho)
            else:
                try:
                    h = hashlib.sha256()
                    with open(caminho, "rb") as f:
                        for chunk in iter(lambda: f.read(8192), b""):
                            h.update(chunk)
                    hash_actual = h.hexdigest()
                    if hash_actual != dados.get("sha256"):
                        modificados.append(caminho)
                    else:
                        print(f"\r  {Cor.VERDE}[✓] OK: {os.path.basename(caminho)}{Cor.RESET}", end="")
                except:
                    pass

        print(f"\n\n  {Cor.AMARELO}RESULTADO DA VERIFICAÇÃO:{Cor.RESET}")
        if modificados:
            print(f"\n  {Cor.VERMELHO}  ⚠ FICHEIROS MODIFICADOS ({len(modificados)}):{Cor.RESET}")
            for f in modificados:
                print(f"  {Cor.VERMELHO}    → {f}{Cor.RESET}")
        if eliminados:
            print(f"\n  {Cor.VERMELHO}  ⚠ FICHEIROS ELIMINADOS ({len(eliminados)}):{Cor.RESET}")
            for f in eliminados:
                print(f"  {Cor.VERMELHO}    → {f}{Cor.RESET}")
        if not modificados and not eliminados:
            print(f"  {Cor.VERDE}  ✅ Integridade verificada — Nenhuma alteração detectada{Cor.RESET}")

    elif modo == "3":
        f1 = input(f"\n{Cor.AMARELO}  [?] Ficheiro 1: {Cor.RESET}").strip()
        f2 = input(f"{Cor.AMARELO}  [?] Ficheiro 2: {Cor.RESET}").strip()

        for caminho in [f1, f2]:
            if not os.path.exists(caminho):
                print(f"{Cor.VERMELHO}  [!] Ficheiro não encontrado: {caminho}{Cor.RESET}")
                return

        hashes = {}
        for caminho in [f1, f2]:
            h = hashlib.sha256()
            with open(caminho, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
            hashes[caminho] = h.hexdigest()

        print(f"\n  {Cor.AMARELO}COMPARAÇÃO DE FICHEIROS:{Cor.RESET}")
        print(f"  {'─'*65}")
        print(f"  {Cor.CIANO}Ficheiro 1:{Cor.RESET} {f1}")
        print(f"  SHA-256: {hashes[f1]}")
        print(f"\n  {Cor.CIANO}Ficheiro 2:{Cor.RESET} {f2}")
        print(f"  SHA-256: {hashes[f2]}")

        if hashes[f1] == hashes[f2]:
            print(f"\n  {Cor.VERDE}{Cor.BOLD}  ✅ FICHEIROS IDÊNTICOS{Cor.RESET}")
        else:
            print(f"\n  {Cor.VERMELHO}{Cor.BOLD}  ✗ FICHEIROS DIFERENTES{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# MENU PRINCIPAL
# ══════════════════════════════════════════════════════════════════════

def menu_principal():
    banner()
    while True:
        separador("MENU PRINCIPAL")
        print(f"""
  {Cor.VERDE}[1]{Cor.RESET} Gerador de Hashes (MD5, SHA1, SHA256, SHA512...)
  {Cor.VERDE}[2]{Cor.RESET} Identificador de Tipo de Hash
  {Cor.VERDE}[3]{Cor.RESET} Quebrador por Dicionário
  {Cor.VERDE}[4]{Cor.RESET} Quebrador por Força Bruta
  {Cor.VERDE}[5]{Cor.RESET} Verificador de Integridade de Ficheiros
  {Cor.VERMELHO}[0]{Cor.RESET} Sair
        """)
        opcao = input(f"{Cor.AMARELO}  [?] Escolhe uma ferramenta: {Cor.RESET}").strip()

        if opcao == "1": gerar_hashes()
        elif opcao == "2": identificar_hash()
        elif opcao == "3": quebrar_dicionario()
        elif opcao == "4": forca_bruta()
        elif opcao == "5": verificar_integridade()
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
