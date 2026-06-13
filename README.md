# 🔐 ldgnu-aur-scanner

**AUR Malware Scanner — Escáner de paquetes AUR comprometidos (Campaña js-digest, Junio 2026)**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Arch Linux](https://img.shields.io/badge/Arch%20Linux-AUR-critical)](https://archlinux.org)
[![GitHub release](https://img.shields.io/github/v/release/ldgnu/ldgnu-aur-scanner)](https://github.com/ldgnu/ldgnu-aur-scanner/releases)

---

## 📋 Descripción | Description

Entre el **11 y 12 de junio de 2026**, el Arch User Repository (AUR) sufrió un ataque masivo donde cuentas de mantenedores fueron comprometidas. Se inyectaron commits maliciosos en **más de 1,500 paquetes** — la lista oficial alcanza **1,579+**, nuestra base de datos contiene **1,739 entradas**.

Los PKGBUILD fueron modificados para instalar `js-digest` (npm), un **troyano infostealer** que exfiltra:
- 🔑 Claves SSH y GPG
- 🌐 Credenciales de navegadores
- 💻 Información del sistema

Esta herramienta te permite **escanear tu sistema** contra la base de datos oficial de paquetes comprometidos y generar un **informe PDF profesional** con pasos de remediación.

---

## 🚀 Instalación | Installation

```bash
# Clonar el repositorio
git clone https://github.com/ldgnu/ldgnu-aur-scanner.git
cd ldgnu-aur-scanner

# Instalar dependencia para PDF
pip3 install fpdf2

# ¡Listo!
python3 aur_scanner.py --scan-only
```

### Dependencias

| Paquete | Versión | Propósito |
|---------|---------|-----------|
| Python 3 | ≥ 3.8 | Lenguaje base |
| fpdf2 | ≥ 2.8 | Generación de PDF |
| pacman | — | Listar paquetes instalados (Arch Linux) |

---

## 🎯 Uso | Usage

### Escaneo rápido (solo terminal)

```bash
python3 aur_scanner.py --scan-only
```

### Escaneo completo con informe PDF

```bash
python3 aur_scanner.py
# Genera: aur_malware_report_YYYYMMDD_HHMMSS.pdf
```

### Ruta de salida personalizada

```bash
python3 aur_scanner.py --report ~/informe-seguridad.pdf
```

### Listar todos los paquetes comprometidos conocidos

```bash
python3 aur_scanner.py --list-threats | less
```

### Actualizar base de datos desde fuente oficial

```bash
python3 aur_scanner.py --update-db
```

---

## 📊 Ejemplo de salida | Sample Output

```
======================================================================
  AUR MALWARE SCANNER - js-digest Campaign (June 2026)
======================================================================

  Scan timestamp: 2026-06-13 14:02:14
  Database: 1739 known compromised packages

  [OK] No known compromised AUR packages detected.

  [OK] No additional indicators of compromise detected.

  ======================================================================
  System is CLEAN
  ======================================================================
```

### Si se detectan paquetes comprometidos:

```
  !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
  !! ALERT: 3 COMPROMISED PACKAGE(S) FOUND !!
  !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
     - exodus-wallet-bin
     - python-miio
     - vim-molokai

  Remove with: sudo pacman -Rns exodus-wallet-bin python-miio vim-molokai
```

---

## 📄 Informe PDF | PDF Report

El informe generado contiene **8 secciones** profesionales:

| Sección | Contenido |
|---------|-----------|
| **1. Executive Summary** | Resultado del escaneo, severidad, resumen ejecutivo |
| **2. Campaign Overview** | Descripción del ataque, vector, impacto, referencias |
| **3. Compromised Packages Detected** | Paquetes comprometidos encontrados con comandos de eliminación |
| **4. Indicators of Compromise** | Detección de js-digest, shell rc sospechosos, etc. |
| **5. Complete Reference List** | Lista completa de los 1,739+ paquetes (varias páginas) |
| **6. Remediation Actions** | 9 pasos numerados con comandos exactos |
| **7. Official Response** | Comunicado oficial de Arch Linux |
| **8. System Information** | Kernel, arquitectura, fecha del escaneo |

### Características del PDF:
- ✅ Portada profesional con severidad (CRITICAL / LOW)
- ✅ Código de colores: rojo (crítico), amarillo (advertencia), azul (informativo)
- ✅ Encabezados y pies de página con numeración
- ✅ Lista de paquetes en formato columnar optimizado
- ✅ Listo para compartir con equipos de seguridad

---

## 🛡️ Indicadores de Compromiso (IOCs) Detectados

La herramienta busca automáticamente:

1. **js-digest npm global** — `npm ls -g js-digest`
2. **Directorios sospechosos** — `/usr/lib/node_modules/js-digest`, `~/.npm/_npx/js-digest`
3. **Shell rc modificados** — Entradas con `curl`, `wget`, `npm install` en `~/.bashrc`, `~/.zshrc`, etc.

---

## 🔄 Pasos de Remediación | Remediation (9 pasos)

| Paso | Acción | Comando |
|------|--------|---------|
| 1 | Eliminar paquetes comprometidos | `sudo pacman -Rns <paquetes>` |
| 2 | Remover js-digest npm | `npm uninstall -g js-digest` |
| 3 | Escanear todo el sistema | `find / -name '*js-digest*'` |
| 4 | Rotar credenciales | `ssh-keygen -t ed25519`, `passwd` |
| 5 | Verificar shell rc | Revisar `.bashrc`, `.zshrc` |
| 6 | Auditar persistencia | `crontab -l`, `systemctl` |
| 7 | Escaneo de malware | `clamscan`, `rkhunter`, `chkrootkit` |
| 8 | Monitorear red | `netstat -tupan`, `lsof -i` |
| 9 | Reinstalación completa | Backup + clean install |

---

## 🏗️ Estructura del Proyecto | Project Structure

```
ldgnu-aur-scanner/
├── aur_scanner.py        # Scanner principal (479 líneas)
├── aur_malware_db.json   # Base de datos de amenazas (1,739 paquetes)
├── README.md             # Esta documentación
└── .gitignore            # Excluye PDFs, pycache, etc.
```

---

## 🔗 Fuentes | Sources

- [Arch Linux News: Active AUR malicious packages incident](https://archlinux.org/news/active-aur-malicious-packages-incident/)
- [Phoronix: More Than 1,500 Affected Packages](https://www.phoronix.com/news/Arch-Linux-AUR-More-Than-1500)
- [Arch Linux Mailing List](https://lists.archlinux.org/archives/list/aur-general@lists.archlinux.org/thread/FGXPCB3ZVCJIV7FX323SBAX2JHYB7ZS4/)
- [Official compromised package list](https://md.archlinux.org/s/SxbqukK6IA)
- [Socket.dev: js-digest analysis](https://socket.dev/npm/package/js-digest)

---

## ⚠️ Disclaimer

Esta herramienta es **educativa/preventiva**. No hay garantía de que la base de datos contenga todos los paquetes comprometidos. Siempre verifica los PKGBUILD manualmente antes de instalar paquetes AUR. El autor no se responsabiliza por el uso indebido de esta herramienta.

---

## 📜 Licencia | License

MIT License — uso libre, modificación y distribución permitidas.

---

<div align="center">
  <b>Hecho con ❤️ para la comunidad Arch Linux</b>
  <br>
  <a href="https://github.com/ldgnu">@ldgnu</a>
</div>
