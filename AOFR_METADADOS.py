#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
║         Atitude  ·  Orientação  ·  Força  ·  Resultado               ║
║          Autor: Alfredo Ociola Francisco Romano                       ║
╚══════════════════════════════════════════════════════════════════════╝

  MÓDULO 10 — METADADOS
  Ficheiro: AOFR_METADADOS.py
  Versão: 1.0.0

  FERRAMENTAS:
  ├─ Ferramenta 1 │ Extracção de metadados de imagens (EXIF)
  ├─ Ferramenta 2 │ Extracção de metadados de PDFs
  ├─ Ferramenta 3 │ Extracção de metadados de documentos DOCX/Office
  ├─ Ferramenta 4 │ Análise de magic bytes e tipo real de ficheiro
  └─ Ferramenta 5 │ Limpeza de metadados (sanitização)

  Dependências │ Biblioteca padrão Python 3.8+
"""

import os
import sys
import struct
import json
import zipfile
import xml.etree.ElementTree as ET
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

# Magic bytes de tipos de ficheiro
MAGIC_BYTES = {
    b'\xff\xd8\xff':           ("JPEG", "image/jpeg"),
    b'\x89PNG\r\n\x1a\n':     ("PNG", "image/png"),
    b'GIF87a':                 ("GIF", "image/gif"),
    b'GIF89a':                 ("GIF", "image/gif"),
    b'BM':                     ("BMP", "image/bmp"),
    b'II*\x00':                ("TIFF", "image/tiff"),
    b'MM\x00*':                ("TIFF", "image/tiff"),
    b'\x00\x00\x01\x00':      ("ICO", "image/x-icon"),
    b'%PDF':                   ("PDF", "application/pdf"),
    b'PK\x03\x04':             ("ZIP/DOCX/XLSX/PPTX", "application/zip"),
    b'\xd0\xcf\x11\xe0':      ("DOC/XLS/PPT (Office antigo)", "application/msoffice"),
    b'MZ':                     ("EXE/DLL (Windows)", "application/exe"),
    b'\x7fELF':                ("ELF (Linux executável)", "application/elf"),
    b'#!':                     ("Script (shebang)", "text/script"),
    b'\x1f\x8b':               ("GZIP", "application/gzip"),
    b'BZh':                    ("BZIP2", "application/bzip2"),
    b'\xfd7zXZ':               ("XZ", "application/xz"),
    b'Rar!':                   ("RAR", "application/rar"),
    b'7z\xbc\xaf':             ("7-ZIP", "application/7z"),
    b'SQLite':                 ("SQLite Database", "application/sqlite"),
    b'\x4d\x5a':               ("PE (Windows)", "application/pe"),
}

# Tags EXIF mais importantes
EXIF_TAGS = {
    0x010E: "ImageDescription",
    0x010F: "Make (Fabricante)",
    0x0110: "Model (Modelo)",
    0x0112: "Orientation",
    0x011A: "XResolution",
    0x011B: "YResolution",
    0x0128: "ResolutionUnit",
    0x0131: "Software",
    0x0132: "DateTime",
    0x013B: "Artist (Autor)",
    0x013E: "WhitePoint",
    0x013F: "PrimaryChromaticities",
    0x0213: "YCbCrPositioning",
    0x8298: "Copyright",
    0x8769: "ExifIFDPointer",
    0x8825: "GPSInfoIFDPointer",
    0x9000: "ExifVersion",
    0x9003: "DateTimeOriginal",
    0x9004: "DateTimeDigitized",
    0x9101: "ComponentsConfiguration",
    0x9102: "CompressedBitsPerPixel",
    0x9201: "ShutterSpeedValue",
    0x9202: "ApertureValue",
    0x9203: "BrightnessValue",
    0x9204: "ExposureBiasValue",
    0x9205: "MaxApertureValue",
    0x9206: "SubjectDistance",
    0x9207: "MeteringMode",
    0x9208: "LightSource",
    0x9209: "Flash",
    0x920A: "FocalLength",
    0xA000: "FlashPixVersion",
    0xA001: "ColorSpace",
    0xA002: "PixelXDimension",
    0xA003: "PixelYDimension",
    0xA005: "Interoperability",
    0xA20E: "FocalPlaneXResolution",
    0xA20F: "FocalPlaneYResolution",
    0xA210: "FocalPlaneResolutionUnit",
    0xA215: "ExposureIndex",
    0xA217: "SensingMethod",
    0xA300: "FileSource",
    0xA301: "SceneType",
    0xA401: "CustomRendered",
    0xA402: "ExposureMode",
    0xA403: "WhiteBalance",
    0xA404: "DigitalZoomRatio",
    0xA405: "FocalLengthIn35mmFilm",
    0xA406: "SceneCaptureType",
    0xA407: "GainControl",
    0xA408: "Contrast",
    0xA409: "Saturation",
    0xA40A: "Sharpness",
}

GPS_TAGS = {
    0: "GPSVersionID",
    1: "GPSLatitudeRef",
    2: "GPSLatitude",
    3: "GPSLongitudeRef",
    4: "GPSLongitude",
    5: "GPSAltitudeRef",
    6: "GPSAltitude",
    7: "GPSTimeStamp",
    12: "GPSSpeedRef",
    13: "GPSSpeed",
    16: "GPSImgDirectionRef",
    17: "GPSImgDirection",
    23: "GPSDestBearingRef",
    24: "GPSDestBearing",
    29: "GPSDateStamp",
    31: "GPSHPositioningError",
}

def banner():
    print(f"""
{Cor.CIANO}{Cor.BOLD}
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
╚══════════════════════════════════════════════════════════════════════╝
{Cor.RESET}
{Cor.AMARELO}  MÓDULO 10 — METADADOS | Versão {VERSION}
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

def info_basica_ficheiro(caminho):
    """Mostra informações básicas do ficheiro."""
    stat = os.stat(caminho)
    tamanho = stat.st_size
    criado = datetime.fromtimestamp(stat.st_ctime).strftime("%d/%m/%Y %H:%M:%S")
    modificado = datetime.fromtimestamp(stat.st_mtime).strftime("%d/%m/%Y %H:%M:%S")
    acedido = datetime.fromtimestamp(stat.st_atime).strftime("%d/%m/%Y %H:%M:%S")

    print(f"\n  {Cor.AMARELO}INFORMAÇÕES DO FICHEIRO:{Cor.RESET}")
    print(f"  {'─'*55}")
    print(f"  Nome       : {os.path.basename(caminho)}")
    print(f"  Caminho    : {caminho}")
    print(f"  Tamanho    : {tamanho:,} bytes ({tamanho/1024:.1f} KB)")
    print(f"  Criado     : {criado}")
    print(f"  Modificado : {modificado}")
    print(f"  Acedido    : {acedido}")
    print(f"  Extensão   : {os.path.splitext(caminho)[1].lower()}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 1 — METADADOS EXIF DE IMAGENS
# ══════════════════════════════════════════════════════════════════════

def extrair_exif():
    separador("FERRAMENTA 1 — EXTRACÇÃO DE METADADOS EXIF DE IMAGENS")

    caminho = input(f"\n{Cor.AMARELO}  [?] Caminho da imagem (JPEG/TIFF): {Cor.RESET}").strip()
    if not os.path.exists(caminho):
        print(f"{Cor.VERMELHO}  [!] Ficheiro não encontrado.{Cor.RESET}")
        return

    info_basica_ficheiro(caminho)

    print(f"\n  {Cor.AMARELO}METADADOS EXIF:{Cor.RESET}")
    print(f"  {'─'*55}")

    try:
        with open(caminho, "rb") as f:
            dados = f.read()

        # Verificar se é JPEG
        if dados[:2] != b'\xff\xd8':
            print(f"  {Cor.AMARELO}  ? Ficheiro não é JPEG — EXIF apenas em JPEG/TIFF{Cor.RESET}")
            return

        # Procurar segmento APP1 (EXIF)
        pos = 2
        exif_data = None
        while pos < len(dados) - 1:
            if dados[pos] != 0xff:
                break
            marcador = dados[pos+1]
            if marcador == 0xe1:  # APP1
                comprimento = struct.unpack(">H", dados[pos+2:pos+4])[0]
                segmento = dados[pos+4:pos+2+comprimento]
                if segmento[:6] == b'Exif\x00\x00':
                    exif_data = segmento[6:]
                    break
            pos += 2 + struct.unpack(">H", dados[pos+2:pos+4])[0]

        if not exif_data:
            print(f"  {Cor.AMARELO}  ? Nenhum dado EXIF encontrado nesta imagem{Cor.RESET}")
            return

        # Parsear IFD
        byte_order = exif_data[:2]
        if byte_order == b'II':
            endian = "<"
        elif byte_order == b'MM':
            endian = ">"
        else:
            print(f"  {Cor.VERMELHO}  [!] Byte order inválido{Cor.RESET}")
            return

        magic = struct.unpack(endian + "H", exif_data[2:4])[0]
        if magic != 42:
            print(f"  {Cor.VERMELHO}  [!] Número mágico TIFF inválido{Cor.RESET}")
            return

        offset_ifd = struct.unpack(endian + "I", exif_data[4:8])[0]

        def ler_ifd(offset, nivel=0):
            metadados = {}
            try:
                num_entries = struct.unpack(endian + "H", exif_data[offset:offset+2])[0]
                for i in range(num_entries):
                    pos_entry = offset + 2 + i * 12
                    if pos_entry + 12 > len(exif_data):
                        break
                    tag = struct.unpack(endian + "H", exif_data[pos_entry:pos_entry+2])[0]
                    tipo = struct.unpack(endian + "H", exif_data[pos_entry+2:pos_entry+4])[0]
                    count = struct.unpack(endian + "I", exif_data[pos_entry+4:pos_entry+8])[0]
                    val_offset = exif_data[pos_entry+8:pos_entry+12]

                    # Tipos: 2=ASCII, 3=SHORT, 4=LONG, 5=RATIONAL
                    valor = None
                    try:
                        if tipo == 2:  # ASCII
                            tamanho_total = count
                            if tamanho_total <= 4:
                                valor = val_offset[:tamanho_total].decode("ascii", errors="ignore").strip("\x00")
                            else:
                                off = struct.unpack(endian + "I", val_offset)[0]
                                valor = exif_data[off:off+tamanho_total].decode("ascii", errors="ignore").strip("\x00")
                        elif tipo == 3:  # SHORT
                            if count == 1:
                                valor = struct.unpack(endian + "H", val_offset[:2])[0]
                            else:
                                off = struct.unpack(endian + "I", val_offset)[0]
                                valor = [struct.unpack(endian + "H", exif_data[off+j*2:off+j*2+2])[0] for j in range(min(count, 10))]
                        elif tipo == 4:  # LONG
                            valor = struct.unpack(endian + "I", val_offset)[0]
                        elif tipo == 5:  # RATIONAL
                            off = struct.unpack(endian + "I", val_offset)[0]
                            num = struct.unpack(endian + "I", exif_data[off:off+4])[0]
                            den = struct.unpack(endian + "I", exif_data[off+4:off+8])[0]
                            valor = f"{num}/{den}" if den != 0 else str(num)
                    except:
                        pass

                    if valor is not None and tag in EXIF_TAGS:
                        metadados[EXIF_TAGS[tag]] = valor

                    # SubIFD (EXIF e GPS)
                    if tag == 0x8769 and tipo == 4:
                        sub_off = struct.unpack(endian + "I", val_offset)[0]
                        metadados.update(ler_ifd(sub_off, nivel+1))
                    elif tag == 0x8825 and tipo == 4:
                        gps_off = struct.unpack(endian + "I", val_offset)[0]
                        metadados["GPS_DATA"] = ler_gps_ifd(gps_off)

            except Exception as e:
                pass
            return metadados

        def ler_gps_ifd(offset):
            gps = {}
            try:
                num_entries = struct.unpack(endian + "H", exif_data[offset:offset+2])[0]
                for i in range(num_entries):
                    pos_entry = offset + 2 + i * 12
                    tag = struct.unpack(endian + "H", exif_data[pos_entry:pos_entry+2])[0]
                    tipo = struct.unpack(endian + "H", exif_data[pos_entry+2:pos_entry+4])[0]
                    count = struct.unpack(endian + "I", exif_data[pos_entry+4:pos_entry+8])[0]
                    val_offset = exif_data[pos_entry+8:pos_entry+12]

                    tag_nome = GPS_TAGS.get(tag, f"GPS_{tag}")
                    try:
                        if tipo == 2:
                            if count <= 4:
                                gps[tag_nome] = val_offset[:count].decode("ascii", errors="ignore").strip("\x00")
                            else:
                                off = struct.unpack(endian + "I", val_offset)[0]
                                gps[tag_nome] = exif_data[off:off+count].decode("ascii", errors="ignore").strip("\x00")
                        elif tipo == 5:
                            off = struct.unpack(endian + "I", val_offset)[0]
                            valores_racionais = []
                            for j in range(count):
                                num = struct.unpack(endian + "I", exif_data[off+j*8:off+j*8+4])[0]
                                den = struct.unpack(endian + "I", exif_data[off+j*8+4:off+j*8+8])[0]
                                valores_racionais.append(f"{num}/{den}")
                            gps[tag_nome] = valores_racionais
                    except:
                        pass
            except:
                pass
            return gps

        metadados = ler_ifd(offset_ifd)

        if metadados:
            gps_info = metadados.pop("GPS_DATA", {})

            for chave, valor in metadados.items():
                print(f"  {Cor.VERDE}  {chave:<35}{Cor.RESET}: {valor}")

            # GPS — dados críticos para privacidade
            if gps_info:
                print(f"\n  {Cor.VERMELHO}{Cor.BOLD}  ⚠ DADOS GPS ENCONTRADOS — INFORMAÇÃO SENSÍVEL:{Cor.RESET}")
                print(f"  {'─'*55}")
                for chave, valor in gps_info.items():
                    print(f"  {Cor.VERMELHO}  {chave:<35}{Cor.RESET}: {valor}")

                # Calcular coordenadas decimais se possível
                try:
                    lat_ref = gps_info.get("GPSLatitudeRef", "N")
                    lon_ref = gps_info.get("GPSLongitudeRef", "E")
                    lat = gps_info.get("GPSLatitude", [])
                    lon = gps_info.get("GPSLongitude", [])

                    if lat and lon and isinstance(lat, list):
                        def racional_para_decimal(r):
                            partes = r.split("/")
                            return int(partes[0]) / int(partes[1]) if len(partes) == 2 and int(partes[1]) != 0 else 0

                        lat_dec = racional_para_decimal(lat[0]) + racional_para_decimal(lat[1])/60 + racional_para_decimal(lat[2])/3600
                        lon_dec = racional_para_decimal(lon[0]) + racional_para_decimal(lon[1])/60 + racional_para_decimal(lon[2])/3600

                        if lat_ref == "S":
                            lat_dec = -lat_dec
                        if lon_ref == "W":
                            lon_dec = -lon_dec

                        print(f"\n  {Cor.VERMELHO}  📍 COORDENADAS:{Cor.RESET}")
                        print(f"  {Cor.VERMELHO}  Latitude  : {lat_dec:.6f}°{lat_ref}{Cor.RESET}")
                        print(f"  {Cor.VERMELHO}  Longitude : {lon_dec:.6f}°{lon_ref}{Cor.RESET}")
                        print(f"  {Cor.VERMELHO}  Google Maps: https://maps.google.com/?q={lat_dec},{lon_dec}{Cor.RESET}")
                except:
                    pass
        else:
            print(f"  {Cor.AMARELO}  ? Estrutura EXIF encontrada mas sem tags legíveis{Cor.RESET}")

    except Exception as e:
        print(f"  {Cor.VERMELHO}  [!] Erro: {e}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 2 — METADADOS DE PDF
# ══════════════════════════════════════════════════════════════════════

def extrair_metadados_pdf():
    separador("FERRAMENTA 2 — EXTRACÇÃO DE METADADOS DE PDF")

    caminho = input(f"\n{Cor.AMARELO}  [?] Caminho do PDF: {Cor.RESET}").strip()
    if not os.path.exists(caminho):
        print(f"{Cor.VERMELHO}  [!] Ficheiro não encontrado.{Cor.RESET}")
        return

    info_basica_ficheiro(caminho)

    print(f"\n  {Cor.AMARELO}METADADOS DO PDF:{Cor.RESET}")
    print(f"  {'─'*55}")

    try:
        with open(caminho, "rb") as f:
            conteudo = f.read()

        # Verificar se é PDF
        if not conteudo[:4] == b'%PDF':
            print(f"  {Cor.VERMELHO}  [!] Não é um ficheiro PDF válido.{Cor.RESET}")
            return

        # Versão do PDF
        versao = conteudo[:8].decode("ascii", errors="ignore")
        print(f"  {Cor.VERDE}  Versão PDF : {versao.strip()}{Cor.RESET}")

        # Extrair metadados XMP/Info
        campos = {
            b"/Title":    "Título",
            b"/Author":   "Autor",
            b"/Subject":  "Assunto",
            b"/Keywords": "Palavras-chave",
            b"/Creator":  "Criador (Software)",
            b"/Producer": "Produtor",
            b"/CreationDate": "Data de Criação",
            b"/ModDate":  "Data de Modificação",
        }

        encontrados = {}
        texto = conteudo.decode("latin-1", errors="ignore")

        for campo_bytes, nome in campos.items():
            campo_str = campo_bytes.decode("latin-1")
            pos = texto.find(campo_str)
            if pos != -1:
                # Extrair valor entre parênteses ou após o campo
                inicio = pos + len(campo_str)
                trecho = texto[inicio:inicio+200].strip()
                if trecho.startswith("("):
                    fim = trecho.find(")")
                    if fim != -1:
                        valor = trecho[1:fim]
                        valor = valor.replace("\r", "").replace("\n", "")
                        if valor.strip():
                            encontrados[nome] = valor.strip()

        if encontrados:
            for nome, valor in encontrados.items():
                # Detectar datas em formato PDF
                if "Date" in nome and valor.startswith("D:"):
                    try:
                        data_str = valor[2:16]
                        data_fmt = f"{data_str[0:4]}-{data_str[4:6]}-{data_str[6:8]} {data_str[8:10]}:{data_str[10:12]}:{data_str[12:14]}"
                        print(f"  {Cor.VERDE}  {nome:<25}{Cor.RESET}: {data_fmt}")
                    except:
                        print(f"  {Cor.VERDE}  {nome:<25}{Cor.RESET}: {valor}")
                else:
                    print(f"  {Cor.VERDE}  {nome:<25}{Cor.RESET}: {valor}")
        else:
            print(f"  {Cor.AMARELO}  ? Nenhum metadado encontrado no dicionário PDF{Cor.RESET}")

        # Verificar XMP
        pos_xmp = texto.find("<?xpacket")
        if pos_xmp != -1:
            fim_xmp = texto.find("<?xpacket end", pos_xmp)
            if fim_xmp != -1:
                xmp = texto[pos_xmp:fim_xmp+30]
                print(f"\n  {Cor.AMARELO}  XMP METADATA ENCONTRADO:{Cor.RESET}")
                # Extrair campos XMP básicos
                campos_xmp = ["dc:title", "dc:creator", "dc:description",
                              "xmp:CreateDate", "xmp:ModifyDate", "pdf:Producer"]
                for campo in campos_xmp:
                    pos_c = xmp.find(f"<{campo}>")
                    if pos_c != -1:
                        inicio_v = pos_c + len(campo) + 2
                        fim_v = xmp.find(f"</{campo}>", inicio_v)
                        if fim_v != -1:
                            valor = xmp[inicio_v:fim_v].strip()
                            if valor:
                                print(f"  {Cor.VERDE}  {campo:<25}{Cor.RESET}: {valor[:80]}")

        # Contar páginas
        num_paginas = texto.count("/Page ")
        if num_paginas > 0:
            print(f"\n  {Cor.VERDE}  Páginas estimadas : ~{num_paginas}{Cor.RESET}")

        # URLs no PDF
        urls = []
        import re
        urls_encontradas = re.findall(r'https?://[^\s\)>]+', texto)
        if urls_encontradas:
            urls_unicas = list(set(urls_encontradas[:10]))
            print(f"\n  {Cor.AMARELO}  URLs ENCONTRADAS ({len(urls_unicas)}):{Cor.RESET}")
            for url in urls_unicas:
                print(f"  {Cor.CIANO}    → {url[:80]}{Cor.RESET}")

    except Exception as e:
        print(f"  {Cor.VERMELHO}  [!] Erro: {e}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 3 — METADADOS DE DOCX/OFFICE
# ══════════════════════════════════════════════════════════════════════

def extrair_metadados_office():
    separador("FERRAMENTA 3 — EXTRACÇÃO DE METADADOS DOCX/XLSX/PPTX")

    caminho = input(f"\n{Cor.AMARELO}  [?] Caminho do ficheiro Office (.docx/.xlsx/.pptx): {Cor.RESET}").strip()
    if not os.path.exists(caminho):
        print(f"{Cor.VERMELHO}  [!] Ficheiro não encontrado.{Cor.RESET}")
        return

    info_basica_ficheiro(caminho)

    print(f"\n  {Cor.AMARELO}METADADOS DO DOCUMENTO OFFICE:{Cor.RESET}")
    print(f"  {'─'*55}")

    try:
        if not zipfile.is_zipfile(caminho):
            print(f"  {Cor.VERMELHO}  [!] Não é um ficheiro Office válido (OOXML).{Cor.RESET}")
            return

        with zipfile.ZipFile(caminho, 'r') as z:
            ficheiros_zip = z.namelist()
            print(f"  {Cor.CIANO}  Ficheiros internos: {len(ficheiros_zip)}{Cor.RESET}\n")

            # Core Properties
            if "docProps/core.xml" in ficheiros_zip:
                print(f"  {Cor.AMARELO}  PROPRIEDADES PRINCIPAIS (core.xml):{Cor.RESET}")
                print(f"  {'─'*50}")
                conteudo_xml = z.read("docProps/core.xml").decode("utf-8", errors="ignore")
                root = ET.fromstring(conteudo_xml)

                ns = {
                    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
                    "dc": "http://purl.org/dc/elements/1.1/",
                    "dcterms": "http://purl.org/dc/terms/",
                    "xsi": "http://www.w3.org/2001/XMLSchema-instance"
                }

                campos_core = [
                    ("dc:title",             "Título"),
                    ("dc:subject",           "Assunto"),
                    ("dc:creator",           "Autor"),
                    ("cp:keywords",          "Palavras-chave"),
                    ("dc:description",       "Descrição"),
                    ("cp:lastModifiedBy",    "Último Editor"),
                    ("cp:revision",          "Revisão"),
                    ("dcterms:created",      "Data de Criação"),
                    ("dcterms:modified",     "Data de Modificação"),
                    ("cp:category",          "Categoria"),
                    ("cp:contentStatus",     "Estado"),
                ]

                for tag, nome in campos_core:
                    prefixo, local = tag.split(":")
                    namespace = ns.get(prefixo, "")
                    elemento = root.find(f"{{{namespace}}}{local}")
                    if elemento is not None and elemento.text:
                        if "Date" in nome:
                            print(f"  {Cor.VERMELHO}  ⚠ {nome:<25}{Cor.RESET}: {elemento.text}")
                        elif nome in ["Autor", "Último Editor"]:
                            print(f"  {Cor.VERMELHO}  ⚠ {nome:<25}{Cor.RESET}: {elemento.text}")
                        else:
                            print(f"  {Cor.VERDE}  {nome:<25}{Cor.RESET}: {elemento.text}")

            # App Properties
            if "docProps/app.xml" in ficheiros_zip:
                print(f"\n  {Cor.AMARELO}  PROPRIEDADES DA APLICAÇÃO (app.xml):{Cor.RESET}")
                print(f"  {'─'*50}")
                conteudo_app = z.read("docProps/app.xml").decode("utf-8", errors="ignore")
                root_app = ET.fromstring(conteudo_app)

                campos_app = [
                    "Application", "AppVersion", "Company",
                    "Pages", "Words", "Characters",
                    "CharactersWithSpaces", "Paragraphs",
                    "Slides", "Notes", "HiddenSlides",
                    "Manager", "Template",
                ]

                ns_app = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"
                for campo in campos_app:
                    elemento = root_app.find(f"{{{ns_app}}}{campo}")
                    if elemento is not None and elemento.text:
                        if campo in ["Company", "Manager"]:
                            print(f"  {Cor.VERMELHO}  ⚠ {campo:<25}{Cor.RESET}: {elemento.text}")
                        else:
                            print(f"  {Cor.VERDE}  {campo:<25}{Cor.RESET}: {elemento.text}")

            # Verificar imagens embutidas
            imagens = [f for f in ficheiros_zip if f.startswith("word/media/") or
                      f.startswith("xl/media/") or f.startswith("ppt/media/")]
            if imagens:
                print(f"\n  {Cor.AMARELO}  MEDIA EMBUTIDA:{Cor.RESET}")
                for img in imagens:
                    print(f"  {Cor.CIANO}    → {img}{Cor.RESET}")

            # Verificar macros
            macros = [f for f in ficheiros_zip if "vba" in f.lower() or f.endswith(".bin")]
            if macros:
                print(f"\n  {Cor.VERMELHO}  ⚠ MACROS/VBA DETECTADOS:{Cor.RESET}")
                for m in macros:
                    print(f"  {Cor.VERMELHO}    → {m}{Cor.RESET}")

    except Exception as e:
        print(f"  {Cor.VERMELHO}  [!] Erro: {e}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 4 — MAGIC BYTES
# ══════════════════════════════════════════════════════════════════════

def analisar_magic_bytes():
    separador("FERRAMENTA 4 — ANÁLISE DE MAGIC BYTES E TIPO REAL DE FICHEIRO")

    caminho = input(f"\n{Cor.AMARELO}  [?] Caminho do ficheiro: {Cor.RESET}").strip()
    if not os.path.exists(caminho):
        print(f"{Cor.VERMELHO}  [!] Ficheiro não encontrado.{Cor.RESET}")
        return

    info_basica_ficheiro(caminho)

    print(f"\n  {Cor.AMARELO}ANÁLISE DE MAGIC BYTES:{Cor.RESET}")
    print(f"  {'─'*55}")

    try:
        with open(caminho, "rb") as f:
            cabecalho = f.read(16)
            f.seek(0)
            primeiros_512 = f.read(512)

        # Mostrar hex dump do cabeçalho
        hex_dump = " ".join(f"{b:02X}" for b in cabecalho)
        ascii_dump = "".join(chr(b) if 32 <= b < 127 else "." for b in cabecalho)
        print(f"  Hex (16B) : {hex_dump}")
        print(f"  ASCII     : {ascii_dump}\n")

        # Identificar tipo
        tipo_identificado = None
        mime_identificado = None

        for magic, (tipo, mime) in MAGIC_BYTES.items():
            if cabecalho[:len(magic)] == magic:
                tipo_identificado = tipo
                mime_identificado = mime
                break

        extensao_declarada = os.path.splitext(caminho)[1].lower()

        if tipo_identificado:
            print(f"  {Cor.VERDE}  ✓ Tipo real     : {tipo_identificado}{Cor.RESET}")
            print(f"  {Cor.VERDE}  ✓ MIME type     : {mime_identificado}{Cor.RESET}")
        else:
            # Tentar detectar texto
            try:
                primeiros_512.decode("utf-8")
                tipo_identificado = "Texto (UTF-8)"
                print(f"  {Cor.VERDE}  ✓ Tipo real     : Ficheiro de texto (UTF-8){Cor.RESET}")
            except:
                print(f"  {Cor.AMARELO}  ? Tipo não reconhecido nos magic bytes{Cor.RESET}")

        print(f"  {Cor.CIANO}  Extensão declarada: {extensao_declarada}{Cor.RESET}")

        # Verificar discrepância
        if tipo_identificado:
            extensao_esperada = {
                "JPEG": [".jpg", ".jpeg"],
                "PNG": [".png"],
                "GIF": [".gif"],
                "PDF": [".pdf"],
                "EXE/DLL (Windows)": [".exe", ".dll"],
                "ELF (Linux executável)": [""],
                "ZIP/DOCX/XLSX/PPTX": [".zip", ".docx", ".xlsx", ".pptx", ".odt"],
            }

            exts_esperadas = extensao_esperada.get(tipo_identificado, [])
            if exts_esperadas and extensao_declarada not in exts_esperadas:
                print(f"\n  {Cor.VERMELHO}  ⚠ DISCREPÂNCIA DETECTADA!{Cor.RESET}")
                print(f"  {Cor.VERMELHO}  Extensão '{extensao_declarada}' não corresponde ao tipo real '{tipo_identificado}'{Cor.RESET}")
                print(f"  {Cor.VERMELHO}  SUSPEITO: Possível ficheiro malicioso com extensão falsa!{Cor.RESET}")
            else:
                print(f"\n  {Cor.VERDE}  ✓ Extensão corresponde ao tipo real{Cor.RESET}")

        # Análise de entropia
        if len(primeiros_512) > 0:
            import math
            freq = {}
            for b in primeiros_512:
                freq[b] = freq.get(b, 0) + 1
            entropia = -sum((c/len(primeiros_512)) * math.log2(c/len(primeiros_512))
                           for c in freq.values() if c > 0)
            print(f"\n  {Cor.AMARELO}  Entropia (primeiros 512B): {entropia:.2f} bits/byte{Cor.RESET}")
            if entropia > 7.5:
                print(f"  {Cor.VERMELHO}  ⚠ Alta entropia — possível ficheiro cifrado, comprimido ou empacotado{Cor.RESET}")
            elif entropia > 6.0:
                print(f"  {Cor.AMARELO}  ? Entropia moderada{Cor.RESET}")
            else:
                print(f"  {Cor.VERDE}  ✓ Entropia normal para ficheiro de texto/dados{Cor.RESET}")

    except Exception as e:
        print(f"  {Cor.VERMELHO}  [!] Erro: {e}{Cor.RESET}")

# ══════════════════════════════════════════════════════════════════════
# FERRAMENTA 5 — LIMPEZA DE METADADOS
# ══════════════════════════════════════════════════════════════════════

def limpar_metadados():
    separador("FERRAMENTA 5 — LIMPEZA/SANITIZAÇÃO DE METADADOS")

    print(f"""
  {Cor.AMARELO}TIPOS SUPORTADOS:{Cor.RESET}
  [1] Limpar metadados de DOCX/XLSX/PPTX
  [2] Mostrar instrução para JPEG (requer ferramenta externa)
    """)

    opcao = input(f"{Cor.AMARELO}  [?] Opção: {Cor.RESET}").strip()

    if opcao == "1":
        caminho = input(f"\n{Cor.AMARELO}  [?] Ficheiro Office a limpar: {Cor.RESET}").strip()
        if not os.path.exists(caminho):
            print(f"{Cor.VERMELHO}  [!] Ficheiro não encontrado.{Cor.RESET}")
            return

        if not zipfile.is_zipfile(caminho):
            print(f"{Cor.VERMELHO}  [!] Não é um ficheiro Office válido.{Cor.RESET}")
            return

        nome_base = os.path.splitext(caminho)[0]
        ext = os.path.splitext(caminho)[1]
        caminho_limpo = f"{nome_base}_LIMPO{ext}"

        print(f"\n{Cor.CIANO}  [*] A limpar metadados...{Cor.RESET}\n")

        # Template core.xml vazio
        core_xml_limpo = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:dcterms="http://purl.org/dc/terms/"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
</cp:coreProperties>'''

        try:
            import shutil
            shutil.copy2(caminho, caminho_limpo)

            with zipfile.ZipFile(caminho_limpo, 'a') as z:
                z.writestr("docProps/core.xml", core_xml_limpo)

            print(f"  {Cor.VERDE}  [✓] Ficheiro limpo guardado: {caminho_limpo}{Cor.RESET}")
            print(f"  {Cor.VERDE}  [✓] Propriedades de autor, datas e editor removidas{Cor.RESET}")
            print(f"\n  {Cor.AMARELO}  Nota: Para limpeza completa incluindo imagens{Cor.RESET}")
            print(f"  {Cor.AMARELO}  recomenda-se também usar LibreOffice ou mat2{Cor.RESET}")
        except Exception as e:
            print(f"  {Cor.VERMELHO}  [!] Erro: {e}{Cor.RESET}")

    elif opcao == "2":
        print(f"""
  {Cor.AMARELO}PARA LIMPAR METADADOS JPEG:{Cor.RESET}
  {'─'*55}
  Linux/macOS:
  $ exiftool -all= ficheiro.jpg
  $ mat2 ficheiro.jpg

  Windows:
  - Clicar direito → Propriedades → Detalhes → "Remover propriedades"
  - Ou usar ExifTool para Windows

  Python (com Pillow instalado):
  from PIL import Image
  img = Image.open("foto.jpg")
  img.save("foto_limpa.jpg")
        """)

# ══════════════════════════════════════════════════════════════════════
# MENU PRINCIPAL
# ══════════════════════════════════════════════════════════════════════

def menu_principal():
    banner()
    while True:
        separador("MENU PRINCIPAL")
        print(f"""
  {Cor.VERDE}[1]{Cor.RESET} Extracção de Metadados EXIF (Imagens JPEG)
  {Cor.VERDE}[2]{Cor.RESET} Extracção de Metadados PDF
  {Cor.VERDE}[3]{Cor.RESET} Extracção de Metadados DOCX/XLSX/PPTX
  {Cor.VERDE}[4]{Cor.RESET} Análise de Magic Bytes e Tipo Real de Ficheiro
  {Cor.VERDE}[5]{Cor.RESET} Limpeza/Sanitização de Metadados
  {Cor.VERMELHO}[0]{Cor.RESET} Sair
        """)
        opcao = input(f"{Cor.AMARELO}  [?] Escolhe uma ferramenta: {Cor.RESET}").strip()

        if opcao == "1": extrair_exif()
        elif opcao == "2": extrair_metadados_pdf()
        elif opcao == "3": extrair_metadados_office()
        elif opcao == "4": analisar_magic_bytes()
        elif opcao == "5": limpar_metadados()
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
