#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
║         Atitude  ·  Orientação  ·  Força  ·  Resultado               ║
║          Autor: Alfredo Ociola Francisco Romano                       ║
╚══════════════════════════════════════════════════════════════════════╝

  MÓDULO 12 — CRYPTO TOOLS
  Ficheiro: AOFR_CRYPTO_TOOLS.py
  Versão: 1.0.0

  FERRAMENTAS:
  ├─ Ferramenta 1 │ Codificação e descodificação (Base64, Hex, ROT13, URL, etc.)
  ├─ Ferramenta 2 │ Cifras clássicas (César, Vigenère, Atbash, Morse, etc.)
  ├─ Ferramenta 3 │ Cifra XOR e análise de XOR
  ├─ Ferramenta 4 │ Esteganografia básica (LSB em imagens BMP)
  └─ Ferramenta 5 │ Gerador de passwords e chaves seguras

  Dependências │ Biblioteca padrão Python 3.8+
"""

import base64
import binascii
import codecs
import hashlib
import hmac
import os
import sys
import math
import struct
import secrets
import string
import urllib.parse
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

# Código Morse
MORSE_ENCODE = {
    'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.',
    'F': '..-.', 'G': '--.', 'H': '....', 'I': '..', 'J': '.---',
    'K': '-.-', 'L': '.-..', 'M': '--', 'N': '-.', 'O': '---',
    'P': '.--.', 'Q': '--.-', 'R': '.-.', 'S': '...', 'T': '-',
    'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-', 'Y': '-.--',
    'Z': '--..', '0': '-----', '1': '.----', '2': '..---', '3': '...--',
    '4': '....-', '5': '.....', '6': '-....', '7': '--...', '8': '---..',
    '9': '----.', '.': '.-.-.-', ',': '--..--', '?': '..--..', '!': '-.-.--',
    ' ': '/', '-': '-....-', '/': '-..-.', '@': '.--.-.', '(': '-.--.',
    ')': '-.--.-',
}
MORSE_DECODE = {v: k for k, v in MORSE_ENCODE.items()}

def banner():
    print(f"""
{Cor.CIANO}{Cor.BOLD}
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
╚══════════════════════════════════════════════════════════════════════╝
{Cor.RESET}
{Cor.AMARELO}  MÓDULO 12 — CRYPTO TOOLS | Versão {VERSION}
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
# FERRAMENTA 1 — CODIFICAÇÃO E DESCODIFICAÇÃO
# ══════════════════════════════════════════════════════════════════════

def codificacao_descodificacao():
    separador("FERRAMENTA 1 — CODIFICAÇÃO E DESCODIFICAÇÃO")

    print(f"""
  {Cor.AMARELO}Operação:{Cor.RESET}
  [1] Codificar  [2] Descodificar  [3] Analisar (detectar formato)
    """)
    operacao = input(f"{Cor.AMARELO}  [?] Operação: {Cor.RESET}").strip()

    texto = input(f"{Cor.AMARELO}  [?] Texto: {Cor.RESET}")
    if not texto:
        return

    formatos = {
        "1":  ("Base64",          lambda t: base64.b64encode(t.encode()).decode(),
                                  lambda t: base64.b64decode(t).decode("utf-8", errors="replace")),
        "2":  ("Base64 URL-safe", lambda t: base64.urlsafe_b64encode(t.encode()).decode(),
                                  lambda t: base64.urlsafe_b64decode(t + "==").decode("utf-8", errors="replace")),
        "3":  ("Base32",          lambda t: base64.b32encode(t.encode()).decode(),
                                  lambda t: base64.b32decode(t).decode("utf-8", errors="replace")),
        "4":  ("Hexadecimal",     lambda t: t.encode().hex(),
                                  lambda t: bytes.fromhex(t).decode("utf-8", errors="replace")),
        "5":  ("Binário",         lambda t: " ".join(format(ord(c), '08b') for c in t),
                                  lambda t: "".join(chr(int(b, 2)) for b in t.split())),
        "6":  ("ROT13",           lambda t: codecs.encode(t, 'rot_13'),
                                  lambda t: codecs.decode(t, 'rot_13')),
        "7":  ("URL Encode",      lambda t: urllib.parse.quote(t),
                                  lambda t: urllib.parse.unquote(t)),
        "8":  ("HTML Entities",   lambda t: t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#x27;"),
                                  lambda t: t.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&#x27;", "'")),
        "9":  ("ASCII Codes",     lambda t: " ".join(str(ord(c)) for c in t),
                                  lambda t: "".join(chr(int(c)) for c in t.split())),
        "10": ("Octal",           lambda t: " ".join(format(ord(c), 'o') for c in t),
                                  lambda t: "".join(chr(int(c, 8)) for c in t.split())),
        "11": ("Unicode Escape",  lambda t: t.encode('unicode_escape').decode(),
                                  lambda t: t.encode().decode('unicode_escape')),
        "12": ("Reverso",         lambda t: t[::-1],
                                  lambda t: t[::-1]),
    }

    if operacao == "3":
        # Análise automática
        print(f"\n{Cor.CIANO}  [*] A analisar formato de: '{texto[:50]}...'{Cor.RESET}\n")

        # Tentar Base64
        try:
            decoded = base64.b64decode(texto + "==").decode("utf-8")
            if all(32 <= ord(c) < 127 for c in decoded):
                print(f"  {Cor.VERDE}  ✓ Base64       → {decoded[:80]}{Cor.RESET}")
        except: pass

        # Tentar Hex
        try:
            if len(texto) % 2 == 0 and all(c in '0123456789abcdefABCDEF' for c in texto):
                decoded = bytes.fromhex(texto).decode("utf-8")
                print(f"  {Cor.VERDE}  ✓ Hexadecimal  → {decoded[:80]}{Cor.RESET}")
        except: pass

        # Tentar ROT13
        decoded_rot = codecs.decode(texto, 'rot_13')
        print(f"  {Cor.AMARELO}  ? ROT13        → {decoded_rot[:80]}{Cor.RESET}")

        # Tentar URL decode
        decoded_url = urllib.parse.unquote(texto)
        if decoded_url != texto:
            print(f"  {Cor.VERDE}  ✓ URL Decode   → {decoded_url[:80]}{Cor.RESET}")

        # Verificar Binário
        partes = texto.split()
        if all(all(c in '01' for c in p) and len(p) == 8 for p in partes):
            try:
                decoded_bin = "".join(chr(int(b, 2)) for b in partes)
                print(f"  {Cor.VERDE}  ✓ Binário      → {decoded_bin[:80]}{Cor.RESET}")
            except: pass

        return

    print(f"\n  {Cor.AMARELO}Formato:{Cor.RESET}")
    for num, (nome, _, _) in formatos.items():
        print(f"  [{num:>2}] {nome}")

    formato = input(f"\n{Cor.AMARELO}  [?] Formato: {Cor.RESET}").strip()

    if formato not in formatos:
        print(f"{Cor.VERMELHO}  [!] Formato inválido.{Cor.RESET}")
        return

    nome_fmt, func_enc, func_dec = formatos[formato]

    try:
        if operacao == "1":
            resultado = func_enc(texto)
            print(f"\n  {Cor.VERDE}  ✓ {nome_fmt} (codificado):{Cor.RESET}")
            print(f"  {resultado}")
        elif operacao == "2":
            resultado = func_dec(texto)
            print(f"\n  {Cor.VERDE}  ✓ {nome_fmt} (descodificado):{Cor.RESET}")
            print(f"  {resultado}")
    except Exception as e:
        print(f"\n  {Cor.VERMELHO}  [!] Erro: {e}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 2 — CIFRAS CLÁSSICAS
# ══════════════════════════════════════════════════════════════════════

def cifras_classicas():
    separador("FERRAMENTA 2 — CIFRAS CLÁSSICAS")

    cifras = [
        "1  → Cifra de César (deslocamento)",
        "2  → Cifra de Vigenère (chave de texto)",
        "3  → Cifra Atbash (inversão do alfabeto)",
        "4  → Cifra de Morse",
        "5  → Cifra Rail Fence (transposição)",
        "6  → Análise de frequência",
        "7  → Força bruta César (quebrar)",
    ]

    print(f"\n  {Cor.AMARELO}Cifras disponíveis:{Cor.RESET}")
    for c in cifras:
        print(f"  [{c}]")

    opcao = input(f"\n{Cor.AMARELO}  [?] Cifra: {Cor.RESET}").strip()

    # ─── César ───────────────────────────────────────────────────────
    if opcao == "1":
        texto = input(f"\n{Cor.AMARELO}  [?] Texto: {Cor.RESET}")
        desl = int(input(f"{Cor.AMARELO}  [?] Deslocamento (1-25): {Cor.RESET}").strip() or "3")
        modo = input(f"{Cor.AMARELO}  [?] (C)ifrar ou (D)escifrar: {Cor.RESET}").strip().upper()

        if modo == "D":
            desl = -desl

        resultado = ""
        for c in texto:
            if c.isalpha():
                base = ord('A') if c.isupper() else ord('a')
                resultado += chr((ord(c) - base + desl) % 26 + base)
            else:
                resultado += c

        print(f"\n  {Cor.VERDE}  Resultado: {resultado}{Cor.RESET}")

    # ─── Vigenère ────────────────────────────────────────────────────
    elif opcao == "2":
        texto = input(f"\n{Cor.AMARELO}  [?] Texto: {Cor.RESET}")
        chave = input(f"{Cor.AMARELO}  [?] Chave: {Cor.RESET}").upper()
        modo = input(f"{Cor.AMARELO}  [?] (C)ifrar ou (D)escifrar: {Cor.RESET}").strip().upper()

        resultado = ""
        idx_chave = 0
        for c in texto:
            if c.isalpha():
                desl = ord(chave[idx_chave % len(chave)]) - ord('A')
                if modo == "D":
                    desl = -desl
                base = ord('A') if c.isupper() else ord('a')
                resultado += chr((ord(c) - base + desl) % 26 + base)
                idx_chave += 1
            else:
                resultado += c

        print(f"\n  {Cor.VERDE}  Resultado: {resultado}{Cor.RESET}")

    # ─── Atbash ──────────────────────────────────────────────────────
    elif opcao == "3":
        texto = input(f"\n{Cor.AMARELO}  [?] Texto: {Cor.RESET}")
        resultado = ""
        for c in texto:
            if c.isalpha():
                base = ord('A') if c.isupper() else ord('a')
                resultado += chr(base + 25 - (ord(c) - base))
            else:
                resultado += c
        print(f"\n  {Cor.VERDE}  Atbash: {resultado}{Cor.RESET}")

    # ─── Morse ───────────────────────────────────────────────────────
    elif opcao == "4":
        texto = input(f"\n{Cor.AMARELO}  [?] Texto: {Cor.RESET}")
        modo = input(f"{Cor.AMARELO}  [?] (C)odificar ou (D)escodificar: {Cor.RESET}").strip().upper()

        if modo == "C":
            resultado = " ".join(MORSE_ENCODE.get(c.upper(), "?") for c in texto)
            print(f"\n  {Cor.VERDE}  Morse: {resultado}{Cor.RESET}")
        else:
            simbolos = texto.split()
            resultado = "".join(MORSE_DECODE.get(s, "?") for s in simbolos)
            print(f"\n  {Cor.VERDE}  Texto: {resultado}{Cor.RESET}")

    # ─── Rail Fence ──────────────────────────────────────────────────
    elif opcao == "5":
        texto = input(f"\n{Cor.AMARELO}  [?] Texto: {Cor.RESET}")
        rails = int(input(f"{Cor.AMARELO}  [?] Número de rails (2-10): {Cor.RESET}").strip() or "3")
        modo = input(f"{Cor.AMARELO}  [?] (C)ifrar ou (D)escifrar: {Cor.RESET}").strip().upper()

        if modo == "C":
            grade = [[] for _ in range(rails)]
            rail_atual = 0
            direcao = 1
            for c in texto:
                grade[rail_atual].append(c)
                if rail_atual == 0:
                    direcao = 1
                elif rail_atual == rails - 1:
                    direcao = -1
                rail_atual += direcao
            resultado = "".join("".join(r) for r in grade)
            print(f"\n  {Cor.VERDE}  Rail Fence: {resultado}{Cor.RESET}")
        else:
            n = len(texto)
            indices = list(range(n))
            grade = [[] for _ in range(rails)]
            rail_atual = 0
            direcao = 1
            for i in range(n):
                grade[rail_atual].append(i)
                if rail_atual == 0:
                    direcao = 1
                elif rail_atual == rails - 1:
                    direcao = -1
                rail_atual += direcao

            resultado = [''] * n
            idx = 0
            for r in grade:
                for pos in r:
                    resultado[pos] = texto[idx]
                    idx += 1
            print(f"\n  {Cor.VERDE}  Decifrado: {''.join(resultado)}{Cor.RESET}")

    # ─── Análise de frequência ───────────────────────────────────────
    elif opcao == "6":
        texto = input(f"\n{Cor.AMARELO}  [?] Texto cifrado a analisar: {Cor.RESET}")

        letras = [c.upper() for c in texto if c.isalpha()]
        total = len(letras)
        freq = {}
        for l in letras:
            freq[l] = freq.get(l, 0) + 1

        freq_ord = sorted(freq.items(), key=lambda x: x[1], reverse=True)

        print(f"\n  {Cor.AMARELO}  FREQUÊNCIA DE LETRAS ({total} letras):{Cor.RESET}")
        print(f"  {'─'*50}")
        freq_pt = "AEOIUSNRTMLCPDVGQHFBZJXWYK"  # Português
        for i, (letra, contagem) in enumerate(freq_ord):
            percentagem = (contagem / total) * 100
            barra = "█" * int(percentagem)
            print(f"  {Cor.VERDE}{letra}{Cor.RESET} {barra:<20} {percentagem:.1f}% ({contagem}x) → possível: {freq_pt[i] if i < len(freq_pt) else '?'}")

        print(f"\n  {Cor.CIANO}  Frequência mais comum em Português: A, E, O, I, U, S, N, R{Cor.RESET}")

    # ─── Força bruta César ───────────────────────────────────────────
    elif opcao == "7":
        texto = input(f"\n{Cor.AMARELO}  [?] Texto cifrado com César: {Cor.RESET}")
        print(f"\n  {Cor.AMARELO}  TODAS AS POSSIBILIDADES (1-25):{Cor.RESET}")
        print(f"  {'─'*55}")
        for desl in range(1, 26):
            resultado = ""
            for c in texto:
                if c.isalpha():
                    base = ord('A') if c.isupper() else ord('a')
                    resultado += chr((ord(c) - base + desl) % 26 + base)
                else:
                    resultado += c
            print(f"  {Cor.VERDE}ROT-{desl:>2}{Cor.RESET}: {resultado}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 3 — CIFRA XOR
# ══════════════════════════════════════════════════════════════════════

def cifra_xor():
    separador("FERRAMENTA 3 — CIFRA XOR E ANÁLISE")

    print(f"""
  {Cor.AMARELO}Operações XOR:{Cor.RESET}
  [1] XOR de texto com chave
  [2] XOR de ficheiro com chave
  [3] Análise de XOR (tentar encontrar chave)
    """)
    opcao = input(f"{Cor.AMARELO}  [?] Operação: {Cor.RESET}").strip()

    if opcao == "1":
        texto = input(f"\n{Cor.AMARELO}  [?] Texto: {Cor.RESET}")
        chave = input(f"{Cor.AMARELO}  [?] Chave (texto ou hex 0x...): {Cor.RESET}").strip()

        if chave.startswith("0x"):
            try:
                chave_bytes = bytes.fromhex(chave[2:])
            except:
                print(f"{Cor.VERMELHO}  [!] Hex inválido.{Cor.RESET}")
                return
        else:
            chave_bytes = chave.encode()

        texto_bytes = texto.encode()
        resultado_bytes = bytes([texto_bytes[i] ^ chave_bytes[i % len(chave_bytes)]
                                for i in range(len(texto_bytes))])

        print(f"\n  {Cor.AMARELO}RESULTADO XOR:{Cor.RESET}")
        print(f"  Hex    : {resultado_bytes.hex()}")
        print(f"  Base64 : {base64.b64encode(resultado_bytes).decode()}")
        print(f"  Texto  : {resultado_bytes.decode('utf-8', errors='replace')}")

    elif opcao == "2":
        caminho = input(f"\n{Cor.AMARELO}  [?] Ficheiro a cifrar/decifrar: {Cor.RESET}").strip()
        if not os.path.exists(caminho):
            print(f"{Cor.VERMELHO}  [!] Ficheiro não encontrado.{Cor.RESET}")
            return

        chave = input(f"{Cor.AMARELO}  [?] Chave: {Cor.RESET}").strip()
        chave_bytes = chave.encode()

        with open(caminho, "rb") as f:
            dados = f.read()

        resultado = bytes([dados[i] ^ chave_bytes[i % len(chave_bytes)] for i in range(len(dados))])

        nome_saida = caminho + ".xor"
        with open(nome_saida, "wb") as f:
            f.write(resultado)

        print(f"\n  {Cor.VERDE}  [✓] Ficheiro XOR guardado: {nome_saida}{Cor.RESET}")
        print(f"  {Cor.VERDE}  [✓] Para reverter, aplica o mesmo processo ao ficheiro .xor{Cor.RESET}")

    elif opcao == "3":
        print(f"\n  {Cor.AMARELO}Formato dos dados cifrados:{Cor.RESET}")
        print(f"  [1] Hexadecimal  [2] Base64")
        fmt = input(f"{Cor.AMARELO}  [?] Formato: {Cor.RESET}").strip()

        dados_raw = input(f"{Cor.AMARELO}  [?] Dados cifrados: {Cor.RESET}").strip()

        try:
            if fmt == "1":
                dados = bytes.fromhex(dados_raw)
            else:
                dados = base64.b64decode(dados_raw + "==")
        except Exception as e:
            print(f"{Cor.VERMELHO}  [!] Erro ao parsear: {e}{Cor.RESET}")
            return

        comp_max = int(input(f"{Cor.AMARELO}  [?] Comprimento máximo da chave a testar (1-20): {Cor.RESET}").strip() or "10")

        print(f"\n{Cor.CIANO}  [*] A tentar chaves de 1 a {comp_max} bytes...{Cor.RESET}\n")

        # Calcular IC (Index of Coincidence) para cada comprimento
        resultados_ic = []
        for comp in range(1, comp_max + 1):
            ic_total = 0
            for offset in range(comp):
                sub = dados[offset::comp]
                freq = {}
                for b in sub:
                    freq[b] = freq.get(b, 0) + 1
                n = len(sub)
                if n > 1:
                    ic = sum(f * (f-1) for f in freq.values()) / (n * (n-1))
                    ic_total += ic
            ic_medio = ic_total / comp if comp > 0 else 0
            resultados_ic.append((comp, ic_medio))

        # IC do inglês ≈ 0.065, texto aleatório ≈ 0.038
        resultados_ic.sort(key=lambda x: abs(x[1] - 0.065))

        print(f"  {Cor.AMARELO}Comprimentos de chave mais prováveis:{Cor.RESET}")
        for comp, ic in resultados_ic[:5]:
            print(f"  {Cor.VERDE}  Comprimento {comp}: IC={ic:.4f}{Cor.RESET}")

        melhor_comp = resultados_ic[0][0]
        print(f"\n  {Cor.CIANO}  [*] A tentar quebrar com chave de {melhor_comp} bytes...{Cor.RESET}")

        chave_descoberta = b""
        for offset in range(melhor_comp):
            sub = dados[offset::melhor_comp]
            # Tentar cada byte possível
            melhor_byte = 0
            melhor_score = -1
            freq_pt = {ord(c): f for c, f in zip("aeoiusnrtlmcdpvghfbzjxwqyk ", [14.6,12.5,10.7,6.2,4.6,7.8,5.1,6.5,5.5,2.9,4.7,4.6,3.7,2.5,1.5,1.2,1.2,0.6,1.1,0.4,0.1,0.2,0.0,0.3,0.0,0.1,15.0])}
            for byte_k in range(256):
                decifrado = bytes([b ^ byte_k for b in sub])
                score = sum(freq_pt.get(b, 0) for b in decifrado)
                if score > melhor_score:
                    melhor_score = score
                    melhor_byte = byte_k
            chave_descoberta += bytes([melhor_byte])

        print(f"  {Cor.VERDE}  Chave provável: {chave_descoberta} ({chave_descoberta.hex()}){Cor.RESET}")

        # Decifrar
        resultado = bytes([dados[i] ^ chave_descoberta[i % len(chave_descoberta)]
                          for i in range(len(dados))])
        print(f"\n  {Cor.VERDE}  Texto decifrado:{Cor.RESET}")
        print(f"  {resultado.decode('utf-8', errors='replace')[:200]}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 4 — ESTEGANOGRAFIA
# ══════════════════════════════════════════════════════════════════════

def esteganografia():
    separador("FERRAMENTA 4 — ESTEGANOGRAFIA LSB EM IMAGENS BMP")

    print(f"""
  {Cor.AMARELO}O que é LSB Steganography:{Cor.RESET}
  Esconde mensagens nos bits menos significativos dos pixels de uma imagem.
  A imagem parece visualmente igual, mas contém dados ocultos.

  {Cor.AMARELO}Operações:{Cor.RESET}
  [1] Esconder mensagem numa imagem BMP
  [2] Extrair mensagem de uma imagem BMP
  [3] Criar imagem BMP de teste
    """)

    opcao = input(f"{Cor.AMARELO}  [?] Operação: {Cor.RESET}").strip()

    if opcao == "3":
        # Criar BMP de teste (50x50 pixels brancos)
        nome = "AOFR_STEGO_TEST.bmp"
        largura, altura = 50, 50
        with open(nome, "wb") as f:
            # BMP Header
            tamanho_ficheiro = 54 + largura * altura * 3
            f.write(b'BM')
            f.write(struct.pack('<I', tamanho_ficheiro))
            f.write(b'\x00\x00\x00\x00')
            f.write(struct.pack('<I', 54))
            # DIB Header
            f.write(struct.pack('<I', 40))
            f.write(struct.pack('<i', largura))
            f.write(struct.pack('<i', -altura))
            f.write(struct.pack('<H', 1))
            f.write(struct.pack('<H', 24))
            f.write(struct.pack('<I', 0))
            f.write(struct.pack('<I', largura * altura * 3))
            f.write(struct.pack('<i', 2835))
            f.write(struct.pack('<i', 2835))
            f.write(struct.pack('<I', 0))
            f.write(struct.pack('<I', 0))
            # Pixels (branco)
            for _ in range(largura * altura):
                f.write(b'\xff\xff\xff')
        print(f"\n  {Cor.VERDE}  [✓] Imagem BMP de teste criada: {nome}{Cor.RESET}")
        return

    elif opcao == "1":
        caminho_bmp = input(f"\n{Cor.AMARELO}  [?] Imagem BMP: {Cor.RESET}").strip()
        mensagem = input(f"{Cor.AMARELO}  [?] Mensagem a esconder: {Cor.RESET}")

        if not os.path.exists(caminho_bmp):
            print(f"{Cor.VERMELHO}  [!] Imagem não encontrada.{Cor.RESET}")
            return

        with open(caminho_bmp, "rb") as f:
            dados = bytearray(f.read())

        # Verificar se é BMP
        if dados[:2] != b'BM':
            print(f"{Cor.VERMELHO}  [!] Não é uma imagem BMP válida.{Cor.RESET}")
            return

        offset_pixels = struct.unpack('<I', dados[10:14])[0]
        pixels = dados[offset_pixels:]

        # Adicionar marcador de fim
        msg_bytes = (mensagem + "\x00AOFR_END").encode("utf-8")
        msg_bits = "".join(format(b, '08b') for b in msg_bytes)

        if len(msg_bits) > len(pixels):
            print(f"{Cor.VERMELHO}  [!] Mensagem demasiado grande para esta imagem.{Cor.RESET}")
            return

        # Esconder bits nos LSBs dos pixels
        for i, bit in enumerate(msg_bits):
            pixels[i] = (pixels[i] & 0xFE) | int(bit)

        dados[offset_pixels:offset_pixels + len(pixels)] = pixels

        nome_saida = caminho_bmp.replace(".bmp", "_STEGO.bmp")
        with open(nome_saida, "wb") as f:
            f.write(dados)

        print(f"\n  {Cor.VERDE}  [✓] Mensagem escondida com sucesso!{Cor.RESET}")
        print(f"  {Cor.VERDE}  [✓] Imagem guardada: {nome_saida}{Cor.RESET}")
        print(f"  {Cor.VERDE}  [✓] Bits usados: {len(msg_bits)}/{len(pixels)}{Cor.RESET}")

    elif opcao == "2":
        caminho_bmp = input(f"\n{Cor.AMARELO}  [?] Imagem BMP com mensagem: {Cor.RESET}").strip()

        if not os.path.exists(caminho_bmp):
            print(f"{Cor.VERMELHO}  [!] Imagem não encontrada.{Cor.RESET}")
            return

        with open(caminho_bmp, "rb") as f:
            dados = f.read()

        if dados[:2] != b'BM':
            print(f"{Cor.VERMELHO}  [!] Não é uma imagem BMP válida.{Cor.RESET}")
            return

        offset_pixels = struct.unpack('<I', bytes(dados[10:14]))[0]
        pixels = dados[offset_pixels:]

        # Extrair bits LSB
        bits = [str(b & 1) for b in pixels[:min(len(pixels), 100000)]]
        chars = []
        for i in range(0, len(bits) - 7, 8):
            byte = int("".join(bits[i:i+8]), 2)
            chars.append(chr(byte))
            # Verificar marcador de fim
            texto_parcial = "".join(chars)
            if "AOFR_END" in texto_parcial:
                mensagem = texto_parcial.split("AOFR_END")[0].replace("\x00", "")
                print(f"\n  {Cor.VERDE}  [✓] Mensagem encontrada:{Cor.RESET}")
                print(f"  {Cor.VERDE}  → {mensagem}{Cor.RESET}")
                return

        print(f"  {Cor.AMARELO}  ? Nenhuma mensagem AOFR encontrada nesta imagem.{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 5 — GERADOR DE PASSWORDS E CHAVES
# ══════════════════════════════════════════════════════════════════════

def gerar_passwords():
    separador("FERRAMENTA 5 — GERADOR DE PASSWORDS E CHAVES SEGURAS")

    print(f"""
  {Cor.AMARELO}Tipos:{Cor.RESET}
  [1] Password aleatória segura
  [2] Passphrase (palavras aleatórias)
  [3] Chave API / Token
  [4] Chave simétrica (AES-256)
  [5] Par de chaves RSA simulado
  [6] UUID v4
  [7] Avaliar força de password
    """)

    opcao = input(f"{Cor.AMARELO}  [?] Tipo: {Cor.RESET}").strip()

    if opcao == "1":
        comprimento = int(input(f"\n{Cor.AMARELO}  [?] Comprimento (mín 12): {Cor.RESET}").strip() or "20")
        comprimento = max(comprimento, 12)
        quantidade = int(input(f"{Cor.AMARELO}  [?] Quantidade: {Cor.RESET}").strip() or "5")

        print(f"\n  {Cor.AMARELO}  PASSWORDS GERADAS:{Cor.RESET}")
        print(f"  {'─'*55}")

        charset = string.ascii_letters + string.digits + "!@#$%&*()-_+=[]{}|;:,.<>?"
        for i in range(quantidade):
            pwd = "".join(secrets.choice(charset) for _ in range(comprimento))
            print(f"  {Cor.VERDE}  [{i+1}] {pwd}{Cor.RESET}")

    elif opcao == "2":
        palavras_pt = [
            "abacate", "bronze", "capital", "destino", "estrela", "folha",
            "gato", "horizonte", "ilha", "janela", "kilo", "laranja",
            "montanha", "nuvem", "oceano", "pedra", "queda", "rio",
            "sol", "terra", "universo", "vento", "xadrez", "zebra",
            "angola", "luanda", "africa", "savana", "baobab", "kibundo",
            "cyber", "hacker", "codigo", "sistema", "rede", "porta",
            "chave", "cifra", "seguro", "forte", "rapido", "silencio",
        ]
        num_palavras = int(input(f"\n{Cor.AMARELO}  [?] Nº de palavras (4-8): {Cor.RESET}").strip() or "5")
        num_palavras = max(4, min(8, num_palavras))
        separador_pp = input(f"{Cor.AMARELO}  [?] Separador (-/_/. /espaço): {Cor.RESET}").strip() or "-"

        print(f"\n  {Cor.AMARELO}  PASSPHRASES GERADAS:{Cor.RESET}")
        print(f"  {'─'*55}")
        for i in range(5):
            pp = separador_pp.join(secrets.choice(palavras_pt) for _ in range(num_palavras))
            print(f"  {Cor.VERDE}  [{i+1}] {pp}{Cor.RESET}")

    elif opcao == "3":
        comprimento = int(input(f"\n{Cor.AMARELO}  [?] Comprimento (32-128): {Cor.RESET}").strip() or "64")
        comprimento = max(32, min(128, comprimento))

        print(f"\n  {Cor.AMARELO}  TOKENS/API KEYS GERADOS:{Cor.RESET}")
        print(f"  {'─'*55}")
        for i in range(3):
            token_hex = secrets.token_hex(comprimento // 2)
            token_url = secrets.token_urlsafe(comprimento)
            print(f"  {Cor.VERDE}  [{i+1}] HEX    : {token_hex}{Cor.RESET}")
            print(f"  {Cor.VERDE}      URL-safe: {token_url[:comprimento]}{Cor.RESET}\n")

    elif opcao == "4":
        print(f"\n  {Cor.AMARELO}  CHAVES SIMÉTRICAS (256-bit / AES-256):{Cor.RESET}")
        print(f"  {'─'*55}")
        for i in range(3):
            chave = secrets.token_bytes(32)
            print(f"  {Cor.VERDE}  [{i+1}] Hex   : {chave.hex()}{Cor.RESET}")
            print(f"  {Cor.VERDE}      Base64: {base64.b64encode(chave).decode()}{Cor.RESET}\n")

    elif opcao == "5":
        print(f"\n  {Cor.AMARELO}  SIMULAÇÃO DE PAR RSA (para demonstração):{Cor.RESET}")
        print(f"  {'─'*55}")
        print(f"  {Cor.CIANO}  Nota: Para RSA real usa python-cryptography ou openssl{Cor.RESET}\n")
        n_bits = 256
        chave_privada = secrets.token_hex(n_bits // 8)
        chave_publica = hashlib.sha256(bytes.fromhex(chave_privada)).hexdigest()
        print(f"  {Cor.VERDE}  Chave Pública (simulada) :{Cor.RESET}")
        print(f"  {chave_publica}")
        print(f"\n  {Cor.VERMELHO}  Chave Privada (simulada):{Cor.RESET}")
        print(f"  {chave_privada}")
        print(f"\n  {Cor.AMARELO}  Para gerar RSA real:{Cor.RESET}")
        print(f"  openssl genrsa -out private.pem 4096")
        print(f"  openssl rsa -in private.pem -pubout -out public.pem")

    elif opcao == "6":
        import uuid
        print(f"\n  {Cor.AMARELO}  UUIDs v4 GERADOS:{Cor.RESET}")
        print(f"  {'─'*55}")
        for i in range(5):
            u = str(uuid.uuid4())
            print(f"  {Cor.VERDE}  [{i+1}] {u}{Cor.RESET}")

    elif opcao == "7":
        pwd = input(f"\n{Cor.AMARELO}  [?] Password a avaliar: {Cor.RESET}")
        if not pwd:
            return

        pontos = 0
        analise = []

        if len(pwd) >= 8:
            pontos += 1
            analise.append(f"  {Cor.VERDE}  ✓ Comprimento ≥ 8 ({len(pwd)} chars){Cor.RESET}")
        else:
            analise.append(f"  {Cor.VERMELHO}  ✗ Comprimento < 8 ({len(pwd)} chars){Cor.RESET}")

        if len(pwd) >= 12:
            pontos += 1
            analise.append(f"  {Cor.VERDE}  ✓ Comprimento ≥ 12{Cor.RESET}")

        if len(pwd) >= 16:
            pontos += 1
            analise.append(f"  {Cor.VERDE}  ✓ Comprimento ≥ 16{Cor.RESET}")

        if any(c.islower() for c in pwd):
            pontos += 1
            analise.append(f"  {Cor.VERDE}  ✓ Letras minúsculas{Cor.RESET}")
        else:
            analise.append(f"  {Cor.VERMELHO}  ✗ Sem letras minúsculas{Cor.RESET}")

        if any(c.isupper() for c in pwd):
            pontos += 1
            analise.append(f"  {Cor.VERDE}  ✓ Letras maiúsculas{Cor.RESET}")
        else:
            analise.append(f"  {Cor.VERMELHO}  ✗ Sem letras maiúsculas{Cor.RESET}")

        if any(c.isdigit() for c in pwd):
            pontos += 1
            analise.append(f"  {Cor.VERDE}  ✓ Números{Cor.RESET}")
        else:
            analise.append(f"  {Cor.VERMELHO}  ✗ Sem números{Cor.RESET}")

        if any(c in "!@#$%&*()-_+=[]{}|;:,.<>?" for c in pwd):
            pontos += 2
            analise.append(f"  {Cor.VERDE}  ✓ Símbolos especiais{Cor.RESET}")
        else:
            analise.append(f"  {Cor.VERMELHO}  ✗ Sem símbolos especiais{Cor.RESET}")

        # Calcular entropia
        charset_size = 0
        if any(c.islower() for c in pwd): charset_size += 26
        if any(c.isupper() for c in pwd): charset_size += 26
        if any(c.isdigit() for c in pwd): charset_size += 10
        if any(c in "!@#$%&*()-_+=" for c in pwd): charset_size += 32
        entropia = len(pwd) * math.log2(charset_size) if charset_size > 0 else 0

        print(f"\n  {Cor.AMARELO}  ANÁLISE DA PASSWORD:{Cor.RESET}")
        print(f"  {'─'*50}")
        for linha in analise:
            print(linha)

        print(f"\n  {Cor.CIANO}  Entropia    : {entropia:.1f} bits{Cor.RESET}")
        print(f"  {Cor.CIANO}  Pontuação   : {pontos}/9{Cor.RESET}")

        niveis = {
            (0, 3): (f"{Cor.VERMELHO}", "MUITO FRACA — Muda já!"),
            (3, 5): (f"{Cor.VERMELHO}", "FRACA"),
            (5, 6): (f"{Cor.AMARELO}", "RAZOÁVEL"),
            (6, 7): (f"{Cor.AMARELO}", "BOA"),
            (7, 8): (f"{Cor.VERDE}", "FORTE"),
            (8, 10):(f"{Cor.VERDE}", "MUITO FORTE ✅"),
        }

        for (min_p, max_p), (cor, nivel) in niveis.items():
            if min_p <= pontos < max_p:
                print(f"\n  {cor}{Cor.BOLD}  NÍVEL: {nivel}{Cor.RESET}")
                break

# ══════════════════════════════════════════════════════════════════════
# MENU PRINCIPAL
# ══════════════════════════════════════════════════════════════════════

def menu_principal():
    banner()
    while True:
        separador("MENU PRINCIPAL")
        print(f"""
  {Cor.VERDE}[1]{Cor.RESET} Codificação e Descodificação (Base64, Hex, ROT13, URL...)
  {Cor.VERDE}[2]{Cor.RESET} Cifras Clássicas (César, Vigenère, Atbash, Morse, Rail Fence)
  {Cor.VERDE}[3]{Cor.RESET} Cifra XOR e Análise de XOR
  {Cor.VERDE}[4]{Cor.RESET} Esteganografia LSB em Imagens BMP
  {Cor.VERDE}[5]{Cor.RESET} Gerador de Passwords e Chaves Seguras
  {Cor.VERMELHO}[0]{Cor.RESET} Sair
        """)
        opcao = input(f"{Cor.AMARELO}  [?] Escolhe uma ferramenta: {Cor.RESET}").strip()

        if opcao == "1": codificacao_descodificacao()
        elif opcao == "2": cifras_classicas()
        elif opcao == "3": cifra_xor()
        elif opcao == "4": esteganografia()
        elif opcao == "5": gerar_passwords()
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
