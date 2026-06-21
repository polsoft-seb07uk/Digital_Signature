# Digital Signature Lite

<p align="center">
  <img src="screenshot.png" alt="Digital Signature Lite — main window" width="480"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.2.2-blue" alt="version"/>
  <img src="https://img.shields.io/badge/python-3.8%2B-blue" alt="python"/>
  <img src="https://img.shields.io/badge/platform-Windows-lightgrey" alt="platform"/>
  <img src="https://img.shields.io/badge/license-Proprietary-red" alt="license"/>
</p>

A modular, self-contained Tkinter panel that wraps Microsoft **SignTool.exe** and exposes digital-signature operations through a clean GUI. It can be embedded into any existing Tkinter application as a regular widget or launched as a standalone tool.

---

## Features

- **Sign files** using PFX certificates with a single click
- **Verify signatures** — with or without timestamp validation (PA / PA+TS)
- **Timestamp support** — configurable URL (defaults to DigiCert)
- **Digest algorithm selector** — sha256 and more, fully customisable
- **Certificate auto-scan** — picks up `.pfx` files from standard locations; custom directory supported
- **Password persistence** — optional encrypted storage via Windows DPAPI
- **Light / Dark theme** — automatic or manual toggle
- **Drag & Drop** — drop files directly onto the panel (requires `tkinterdnd2`)
- **Background processing** — sign/verify runs on a worker thread; UI stays responsive
- **Log viewer** — built-in rotating log with colour-coded entries and search filter
- **Embeddable widget** — drop `DigitalSignature.py` into any project and use `DigitalSignaturePanel` as a standard `tk.Frame`
- **Root CA / Intermediate CA installation** helpers
- **Self-signed certificate creator** built in

---

## Requirements

| Dependency | Notes |
|---|---|
| Python 3.8+ | Standard library only for core functionality |
| `Pillow` | Optional — logo rendering in header |
| `tkinterdnd2` | Optional — drag & drop support |
| `SignTool.exe` | Required — part of Windows SDK / Visual Studio Build Tools |

> **Windows only.** The panel relies on `SignTool.exe` and Windows DPAPI for password encryption.

---

## Installation

```bash
pip install pillow tkinterdnd2   # optional extras
```

No additional install step needed — `DigitalSignature.py` is a single self-contained file.

---

## Usage

### Standalone

```bash
python DigitalSignature.py
```

### Embedded in your application

```python
import tkinter as tk
from DigitalSignature import DigitalSignaturePanel

root = tk.Tk()
panel = DigitalSignaturePanel(root)
panel.pack(fill="both", expand=True)
root.mainloop()
```

---

## Architecture

The module is split into **5 internal sub-modules** — all in a single file:

| Module | Role |
|---|---|
| `DSConfig` | Configuration persistence (JSON + DPAPI encryption) |
| `DSLogger` | Rotating file logger factory |
| `DSSignTool` | `subprocess` wrapper around `signtool.exe` |
| `DSTheme` | Light/dark theme engine + widget registry |
| `DSPanel` | The embeddable `tk.Frame` GUI widget |

---

## Changelog

### v1.2.2 (2026) — Responsiveness
- Sign/verify operations now run on a **background thread**; UI never freezes during long timestamp-server waits
- All action buttons disabled as a group while a job is running
- Closing the window mid-job now prompts for confirmation

### v1.2.1 (2026) — Security & Bug Fixes
- PFX password **redacted** from log output (`/p ***`)
- Encrypted password cleared from `config.json` when "Save password" is unchecked
- Fixed spurious *"PFX password is not correct"* on app restart — password now tied to the exact certificate path

### v1.1.0 (2026) — Performance & Fixes
- `DSSignTool.find()` cached with `@lru_cache` — no longer scans disk on every call
- Fixed drop handling for paths with spaces
- Fixed log viewer line numbering when filters are active

---

## Author & License

**Sebastian Januchowski** · [polsoft.ITS™ Group](mailto:polsoft.its@fastservice.com)  
Copyright © 2026 Sebastian Januchowski & polsoft.ITS™. All rights reserved.

---
---

# Digital Signature Lite — wersja polska 🇵🇱

<p align="center">
  <img src="screenshot.png" alt="Digital Signature Lite — okno główne" width="480"/>
</p>

Modularny, w pełni samodzielny panel Tkinter opakowujący Microsoft **SignTool.exe**, udostępniający operacje podpisu cyfrowego przez przejrzysty interfejs graficzny. Może być osadzony w dowolnej aplikacji Tkinter jako zwykły widget lub uruchomiony jako samodzielne narzędzie.

---

## Funkcje

- **Podpisywanie plików** certyfikatami PFX jednym kliknięciem
- **Weryfikacja podpisów** — z opcjonalną weryfikacją znacznika czasu (PA / PA+TS)
- **Obsługa znacznika czasu** — konfigurowalny URL (domyślnie DigiCert)
- **Wybór algorytmu skrótu** — sha256 i inne, w pełni konfigurowalne
- **Automatyczne wykrywanie certyfikatów** — skanuje standardowe lokalizacje `.pfx`; obsługuje niestandardowy katalog
- **Zapamiętywanie hasła** — opcjonalnie zaszyfrowane przez Windows DPAPI
- **Jasny / Ciemny motyw** — automatyczny lub ręczny przełącznik
- **Przeciągnij i upuść** — pliki można przeciągać bezpośrednio na panel (wymaga `tkinterdnd2`)
- **Przetwarzanie w tle** — operacje podpisywania/weryfikacji działają w wątku roboczym; interfejs pozostaje responsywny
- **Przeglądarka logów** — wbudowany plik logu z kolorowaniem wpisów i filtrem wyszukiwania
- **Osadzalny widget** — wystarczy dodać `DigitalSignature.py` do projektu i użyć `DigitalSignaturePanel` jako standardowej ramki `tk.Frame`
- **Instalator Root CA / Intermediate CA**
- **Kreator certyfikatów samo-podpisanych**

---

## Wymagania

| Zależność | Uwagi |
|---|---|
| Python 3.8+ | Tylko biblioteka standardowa dla podstawowej funkcjonalności |
| `Pillow` | Opcjonalne — wyświetlanie logo w nagłówku |
| `tkinterdnd2` | Opcjonalne — obsługa przeciągnij i upuść |
| `SignTool.exe` | Wymagane — część Windows SDK / Visual Studio Build Tools |

> **Tylko Windows.** Panel korzysta z `SignTool.exe` i Windows DPAPI do szyfrowania haseł.

---

## Instalacja

```bash
pip install pillow tkinterdnd2   # opcjonalne dodatki
```

Nie są wymagane żadne dodatkowe kroki instalacji — `DigitalSignature.py` to pojedynczy, samodzielny plik.

---

## Użytkowanie

### Standalone (samodzielny)

```bash
python DigitalSignature.py
```

### Osadzony w aplikacji

```python
import tkinter as tk
from DigitalSignature import DigitalSignaturePanel

root = tk.Tk()
panel = DigitalSignaturePanel(root)
panel.pack(fill="both", expand=True)
root.mainloop()
```

---

## Autor i licencja

**Sebastian Januchowski** · [polsoft.ITS™ Group](mailto:polsoft.its@fastservice.com)  
Copyright © 2026 Sebastian Januchowski & polsoft.ITS™. Wszelkie prawa zastrzeżone.
