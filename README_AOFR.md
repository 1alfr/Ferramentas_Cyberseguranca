<div align="center">

```
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y        ║
║         Atitude  ·  Orientação  ·  Força  ·  Resultado               ║
║          Autor: Alfredo Ociola Francisco Romano                       ║
╚══════════════════════════════════════════════════════════════════════╝
```

# ⚔️ Arsenal Bélico de Cibersegurança — Módulos 7 a 12

**Colecção profissional de scripts Python para profissionais e estudantes de Cibersegurança**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python)
![Cibersegurança](https://img.shields.io/badge/Área-Cibersegurança-red?style=for-the-badge&logo=shield)
![Licença](https://img.shields.io/badge/Uso-Autorizado%20Apenas-yellow?style=for-the-badge)
![Versão](https://img.shields.io/badge/Versão-1.0.0-green?style=for-the-badge)
![Zero Deps](https://img.shields.io/badge/Dependências-Zero-brightgreen?style=for-the-badge)

</div>

---

## 📖 Sobre este Pacote

O presente pacote representa a **segunda fase do Arsenal Bélico de Cibersegurança da AOFR TECH**, compreendendo os **Módulos 7 a 12**. Estes 6 módulos Python foram desenvolvidos de raiz para profissionais, auditores e estudantes de cibersegurança, cobrindo desde investigação OSINT avançada até criptografia aplicada. Todos os scripts funcionam com a **biblioteca padrão do Python 3.8+**, sem necessidade de instalar dependências externas.

---

## 📦 Módulos Disponíveis

| # | Ficheiro | Categoria | Ferramentas |
|---|----------|-----------|-------------|
| 7 | `AOFR_USERNAME_OSINT.py` | 🔎 Username OSINT | Pesquisa em 100+ plataformas · Relatório detalhado · Exportação TXT/CSV · Análise de perfil |
| 8 | `AOFR_EMAIL_OSINT.py` | 📧 Email OSINT | Validação de formato · Investigação de domínio · Verificação SMTP · Enumeração · Relatório |
| 9 | `AOFR_HASH_TOOLS.py` | 🔐 Hash Tools | Gerador de hashes · Identificador de tipo · Quebrador por dicionário · Força bruta · Integridade |
| 10 | `AOFR_METADADOS.py` | 🗂️ Metadados | EXIF de imagens · Metadados PDF · Metadados DOCX · Magic bytes · Limpeza/Sanitização |
| 11 | `AOFR_DORKING.py` | 🌐 Google Dorking | Dorks por categoria · Reconhecimento de alvo · Descoberta de vulnerabilidades · Dados sensíveis · Exportação |
| 12 | `AOFR_CRYPTO_TOOLS.py` | 🔒 Crypto Tools | Codificação/Descodificação · Cifras clássicas · Cifra XOR · Esteganografia LSB · Gerador de passwords |

---

## 🔍 Detalhe dos Módulos

<details>
<summary><strong>📌 Módulo 7 — Username OSINT (Sherlock-like)</strong></summary>

```
Ficheiro: AOFR_USERNAME_OSINT.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Pesquisa de Username | Verificação em 100+ plataformas populares (redes sociais, fóruns, gaming, etc.) |
| Relatório Detalhado | Listagem completa de resultados encontrados e não encontrados |
| Exportação TXT e CSV | Geração de ficheiros de relatório para análise posterior |
| Verificação de Disponibilidade | Checa se um username está livre ou em uso |
| Análise de Perfil | Extracção de metadados HTTP dos perfis encontrados |

> ⚡ Utiliza threading para verificações em paralelo, maximizando a velocidade

</details>

<details>
<summary><strong>📌 Módulo 8 — Email OSINT</strong></summary>

```
Ficheiro: AOFR_EMAIL_OSINT.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Validação de Formato | Verificação de sintaxe e estrutura do endereço de email |
| Investigação de Domínio | Registos MX, SPF, DKIM e DMARC do domínio alvo |
| Verificação SMTP | Confirmação da existência real da caixa de correio |
| Enumeração de Emails | Geração de variantes comuns de email por domínio |
| Relatório de Investigação | Documento completo com todos os resultados da análise |

</details>

<details>
<summary><strong>📌 Módulo 9 — Hash Tools</strong></summary>

```
Ficheiro: AOFR_HASH_TOOLS.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Gerador de Hashes | Suporte a MD5, SHA1, SHA256, SHA512, SHA3 e BLAKE2 |
| Identificador de Tipo | Detecção automática do algoritmo com base no comprimento/formato |
| Quebrador por Dicionário | Ataque de dicionário com wordlists personalizadas |
| Quebrador por Força Bruta | Ataque exaustivo configurável por charset e comprimento |
| Verificador de Integridade | Comparação de hashes para validação de ficheiros |

</details>

<details>
<summary><strong>📌 Módulo 10 — Metadados</strong></summary>

```
Ficheiro: AOFR_METADADOS.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Extracção EXIF | Metadados completos de imagens (câmara, GPS, timestamps, etc.) |
| Metadados de PDFs | Autor, criador, datas, software e propriedades do documento |
| Metadados DOCX/Office | Extracção de metadados de documentos Word e Office Open XML |
| Análise de Magic Bytes | Identificação do tipo real de ficheiro independente da extensão |
| Limpeza de Metadados | Sanitização e remoção de informação sensível de ficheiros |

</details>

<details>
<summary><strong>📌 Módulo 11 — Google Dorking OSINT</strong></summary>

```
Ficheiro: AOFR_DORKING.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Gerador de Dorks por Categoria | Dorks para ficheiros expostos, painéis de login, câmaras, etc. |
| Reconhecimento de Alvo | Dorks personalizados para domínio ou empresa específica |
| Descoberta de Vulnerabilidades | Dorks para erros SQL, ficheiros de configuração, versões expostas |
| Exposição de Dados Sensíveis | Dorks para credenciais, backups e documentos críticos |
| Exportador de Relatório | Geração de relatório completo com todos os dorks compilados |

> 📝 Este módulo **gera os dorks** para o utilizador pesquisar no browser — não efectua pesquisas automáticas no Google, evitando bloqueios e CAPTCHAs

</details>

<details>
<summary><strong>📌 Módulo 12 — Crypto Tools</strong></summary>

```
Ficheiro: AOFR_CRYPTO_TOOLS.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Codificação e Descodificação | Base64, Base32, Hex, Binário, ROT13, URL, HTML, ASCII, Octal, Unicode |
| Cifras Clássicas | César, Vigenère, Atbash, Morse, Rail Fence com encode/decode |
| Cifra XOR e Análise | Encriptação XOR e análise de frequências para quebra de chave |
| Esteganografia LSB | Ocultação e extracção de mensagens em imagens BMP (Least Significant Bit) |
| Gerador de Passwords | Passwords, passphrases, tokens, chaves AES-256 e avaliador de força |

</details>

---

## 🚀 Como Usar

### Pré-requisitos
- Python 3.8 ou superior
- Sem dependências externas — apenas biblioteca padrão

### Instalação

```bash
# Clonar o repositório
git clone https://github.com/SEU_USUARIO/Arsenal_Belico_Cyberseguranca.git

# Entrar na pasta
cd Arsenal_Belico_Cyberseguranca
```

### Execução (Windows)

```bash
python AOFR_USERNAME_OSINT.py
python AOFR_EMAIL_OSINT.py
python AOFR_HASH_TOOLS.py
python AOFR_METADADOS.py
python AOFR_DORKING.py
python AOFR_CRYPTO_TOOLS.py
```

### Execução (Linux / macOS)

```bash
# Tornar executáveis
chmod +x AOFR_*.py

# Executar módulos
python3 AOFR_USERNAME_OSINT.py
python3 AOFR_EMAIL_OSINT.py
python3 AOFR_HASH_TOOLS.py
python3 AOFR_METADADOS.py
python3 AOFR_DORKING.py
python3 AOFR_CRYPTO_TOOLS.py
```

---

## 📁 Estrutura do Repositório

```
Arsenal_Belico_Cybersegurança/
│
├── README.md                        # Este ficheiro
│
├── AOFR_USERNAME_OSINT.py           # Módulo 7  — Username OSINT
├── AOFR_EMAIL_OSINT.py              # Módulo 8  — Email OSINT
├── AOFR_HASH_TOOLS.py               # Módulo 9  — Hash Tools
├── AOFR_METADADOS.py                # Módulo 10 — Metadados
├── AOFR_DORKING.py                  # Módulo 11 — Google Dorking OSINT
└── AOFR_CRYPTO_TOOLS.py             # Módulo 12 — Crypto Tools
```

---

## ⚠️ Aviso Legal

> **LEITURA OBRIGATÓRIA ANTES DE UTILIZAR QUALQUER SCRIPT**

Todos os scripts deste repositório são de uso **EXCLUSIVO** em:

- ✅ Testes de penetração com **autorização escrita** do proprietário do sistema
- ✅ Auditoria de sistemas e infraestrutura **própria**
- ✅ Ambientes de **laboratório e formação controlada**
- ✅ Resposta a incidentes em sistemas **sob gestão própria**

O uso não autorizado contra sistemas de terceiros constitui **crime informático** nos termos da legislação aplicável em Angola e internacionalmente, incluindo a **Budapest Convention on Cybercrime**.

A **AOFR TECH** e o autor **Alfredo Ociola Francisco Romano** declaram **zero responsabilidade** por uso indevido destes scripts.

---

## 👤 Autor

**Alfredo Ociola Francisco Romano**
🏢 AOFR TECH — *Atitude · Orientação · Força · Resultado*

---

<div align="center">

**© 2025 Alfredo Ociola Francisco Romano — AOFR TECH**

*"Atitude · Orientação · Força · Resultado"*

</div>
