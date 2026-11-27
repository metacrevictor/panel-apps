#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Agente de máquina de Panel Nube (versión 1.0.0).

Un solo archivo, solo biblioteca estándar de Python 3.8 o más nuevo.

Qué hace, en orden (investigacion/06-protocolo-de-maquinas.md):
  1. mide el hardware REAL de la máquina donde corre (nunca inventa un dato),
  2. se registra en el panel (POST /api/maquina/registro) con el secreto del ticket,
  3. pide tareas de UNA sola orden (oficio 'forja': compilar, probar y publicar),
  4. las ejecuta (prueba de humo y 'comando-repo'; nunca un shell arbitrario),
  5. manda latidos cada 20 s con la medición de cpu, ram y disco,
  6. entrega el resultado y cierra. NUNCA se queda esperando más trabajo.

Entorno que lee (todo opcional salvo PANEL_URL y la credencial):
  PANEL_URL            https://<panel>.workers.dev
  PANEL_ORDEN          la orden de esta ejecución (también acepta --orden y PANEL_ORDER_ID)
  PANEL_TICKET         tk_<id>.<secreto>, de un solo uso
  PANEL_PROVEEDOR      github-actions | codespaces | kaggle | local-prueba
  PANEL_DURACION_MAX_S tope de duración si es menor que el del proveedor
  PANEL_IDLE_S         segundos que espera una tarea antes de salir (por defecto, el del panel: 90)
  PANEL_REPO_DIR       carpeta del repo sobre la que corre 'comando-repo'
  PANEL_SPOOL_DIR      dónde guarda resultados pendientes de reenviar
"""
import argparse
import base64
import ctypes
import hashlib
import hmac
import json
import os
import platform
import random
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

VERSION = "1.0.0"
PROTOCOLO = 1

# Oficio que concede el panel a GitHub en la fase 2 (nube/PROTOCOLO-MAQUINAS.md §6) y sus tipos.
OFICIO_FORJA = "forja"
OFICIOS_PERMITIDOS = (OFICIO_FORJA,)
TIPOS_FORJA = ("compilar", "probar", "publicar")

# Duración máxima por proveedor (segundos), ya con margen (06 sección 13).
DURACION_PROVEEDOR_S = {
    "github-actions": 350 * 60,
    "codespaces": 11 * 3600,
    "kaggle": 9 * 3600,
}
DURACION_DEFECTO_S = 3600

# Lista CERRADA de comandos que 'comando-repo' puede ejecutar. La orden del panel
# solo nombra una clave; los argumentos salen de aquí, nunca del panel.
COMANDOS_PERMITIDOS = {
    "npm-ci": ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
    "npm-test": ["npm", "test"],
    "npm-build": ["npm", "run", "build"],
    "npm-lint": ["npm", "run", "lint"],
    "node-version": ["node", "--version"],
    "pytest": ["python3", "-m", "pytest", "-q"],
    "unittest": ["python3", "-m", "unittest", "discover", "-v"],
    "compilar-python": ["python3", "-m", "compileall", "-q", "."],
    "git-estado": ["git", "status", "--short"],
    "git-ultimos": ["git", "log", "-n", "5", "--oneline"],
    "git-archivos": ["git", "ls-files"],
}
# Variables que sí heredan los subprocesos (todo lo demás, incluidas las credenciales, se quita).
ENTORNO_PERMITIDO = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP",
                     "SYSTEMROOT", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA")
MAX_SALIDA_BYTES = 64 * 1024


class Fatal(Exception):
    """Error del que no se puede volver: el agente cierra."""


class Transitorio(Exception):
    """Error que ya agotó sus reintentos."""


class Rechazado(Exception):
    """El panel rechazó el mensaje con un 4xx que no se reintenta."""

    def __init__(self, codigo_http, codigo, mensaje=""):
        super().__init__("%s %s %s" % (codigo_http, codigo, mensaje))
        self.codigo_http = codigo_http
        self.codigo = codigo


# --------------------------------------------------------------------------------------
# Utilidades: base64, firma, redactor, reintentos
# --------------------------------------------------------------------------------------

def b64url_decode(texto):
    texto = texto.strip()
    return base64.urlsafe_b64decode(texto + "=" * (-len(texto) % 4))


def clave_bytes(clave):
    """Convierte una clave (texto base64url del panel) en los bytes que se usan en HMAC.

    Decisión del protocolo 06: la clave de sesión viaja como base64url de 32 bytes y se
    firma con esos 32 bytes. Si no es base64url válido se usa el texto tal cual.
    """
    if isinstance(clave, bytes):
        return clave
    try:
        return b64url_decode(clave)
    except Exception:
        return clave.encode("utf-8")


def sha256_hex(datos):
    if isinstance(datos, str):
        datos = datos.encode("utf-8")
    return hashlib.sha256(datos).hexdigest()


def cadena_canonica(metodo, ruta, ts, nonce, seq, cuerpo):
    """Cadena que se firma (06 sección 4.4): líneas unidas con salto de línea."""
    return "\n".join(["v1", metodo.upper(), ruta, str(int(ts)), nonce, str(int(seq)), sha256_hex(cuerpo)])


def firmar(clave, metodo, ruta, ts, nonce, seq, cuerpo):
    return hmac.new(clave_bytes(clave), cadena_canonica(metodo, ruta, ts, nonce, seq, cuerpo).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def firma_respuesta(clave, nonce_peticion, cuerpo):
    """X-Panel-Firma = HMAC(clave, "v1\\nresp\\n" + nonce + "\\n" + sha256(cuerpo))."""
    texto = "v1\nresp\n%s\n%s" % (nonce_peticion, sha256_hex(cuerpo))
    return hmac.new(clave_bytes(clave), texto.encode("utf-8"), hashlib.sha256).hexdigest()


def espera_reintento(n, rnd=random.random):
    """min(60, 2^n) × aleatorio(0,75 … 1,25) segundos (06 sección 9.2)."""
    return min(60.0, float(2 ** n)) * (0.75 + 0.5 * rnd())


PATRONES_SECRETOS = [
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"KGAT_[A-Za-z0-9]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"(?i)authorization:\s*\S+(\s+\S+)?"),
    re.compile(r"tk_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{16,}"),
]


class Redactor:
    """Todo texto que sale del agente pasa antes por aquí (06 sección 4.6)."""

    def __init__(self, secretos=()):
        self._secretos = []
        for s in secretos:
            self.agregar(s)

    def agregar(self, secreto):
        if secreto and len(secreto) >= 6 and secreto not in self._secretos:
            self._secretos.append(secreto)

    def limpiar(self, texto):
        if not texto:
            return texto
        for s in self._secretos:
            texto = texto.replace(s, "***")
        for patron in PATRONES_SECRETOS:
            texto = patron.sub("***", texto)
        return texto


def enmascarar(valor, proveedor):
    """En GitHub Actions hay que registrar cada secreto con ::add-mask:: antes de usarlo."""
    if proveedor == "github-actions" and valor:
        print("::add-mask::" + valor, flush=True)


# --------------------------------------------------------------------------------------
# Medición del hardware real (todo medido en la propia máquina; lo desconocido es None)
# --------------------------------------------------------------------------------------

def _leer(ruta):
    try:
        with open(ruta, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _mib(bytes_):
    return int(bytes_ // (1024 * 1024))


def parsear_meminfo(texto):
    """Devuelve MiB de /proc/meminfo: total, disponible y swap. Valores ausentes = None."""
    salida = {"total_mb": None, "libre_mb": None, "swap_mb": None}
    if not texto:
        return salida
    claves = {"MemTotal": "total_mb", "MemAvailable": "libre_mb", "SwapTotal": "swap_mb"}
    for linea in texto.splitlines():
        m = re.match(r"^(\w+):\s+(\d+)\s*kB", linea)
        if m and m.group(1) in claves:
            salida[claves[m.group(1)]] = int(m.group(2)) // 1024
    return salida


def parsear_cpuinfo(texto):
    """Modelo de procesador y número de hilos que lista /proc/cpuinfo."""
    modelo, hilos = None, 0
    for linea in (texto or "").splitlines():
        if linea.startswith("processor"):
            hilos += 1
        elif modelo is None and (linea.startswith("model name") or linea.startswith("Model name")
                                 or linea.startswith("Hardware")):
            modelo = linea.split(":", 1)[1].strip() or None
    return {"modelo": modelo, "hilos": hilos or None}


def parsear_os_release(texto):
    datos = {}
    for linea in (texto or "").splitlines():
        if "=" in linea:
            k, v = linea.split("=", 1)
            datos[k.strip()] = v.strip().strip('"')
    return datos


def parsear_cgroup_cpu_max(texto):
    """'/sys/fs/cgroup/cpu.max' -> núcleos (float) o None si no hay límite."""
    partes = (texto or "").split()
    if len(partes) >= 2 and partes[0] != "max":
        try:
            return round(int(partes[0]) / int(partes[1]), 2)
        except (ValueError, ZeroDivisionError):
            return None
    return None


def parsear_cgroup_memoria(texto):
    """'/sys/fs/cgroup/memory.max' -> MiB o None si no hay límite."""
    t = (texto or "").strip()
    if t and t != "max" and t.isdigit():
        valor = int(t)
        if valor < (1 << 50):
            return _mib(valor)
    return None


def normalizar_arquitectura(maquina):
    m = (maquina or "").lower()
    if m in ("x86_64", "amd64", "x64"):
        return "x64"
    if m in ("aarch64", "arm64", "armv8l"):
        return "arm64"
    return m or None


def parsear_nvidia_smi(texto):
    """Lee la salida de nvidia-smi --query-gpu=... --format=csv,noheader,nounits.

    Orden de columnas: index,name,memory.total,memory.used,memory.free,driver_version[,compute_cap].
    Tolera columnas ausentes y '[N/A]' (el formato no está garantizado entre controladores).
    """
    gpus = []

    def numero(x):
        x = (x or "").strip()
        if not x or x.startswith("[") or x.upper() == "N/A":
            return None
        try:
            return int(float(x))
        except ValueError:
            return None

    for linea in (texto or "").splitlines():
        c = [x.strip() for x in linea.split(",")]
        if len(c) < 3 or not c[0].isdigit():
            continue
        gpus.append({
            "i": int(c[0]),
            "modelo": c[1] or None,
            "vram_total_mb": numero(c[2]),
            "vram_libre_mb": numero(c[4]) if len(c) > 4 else None,
            "controlador": (c[5] if len(c) > 5 and c[5] and not c[5].startswith("[") else None),
            "cc": (c[6] if len(c) > 6 and c[6] and not c[6].startswith("[") else None),
        })
    return gpus


def _ejecutar_corto(argv, tiempo=10):
    try:
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=tiempo,
                           shell=False, universal_newlines=True)
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def medir_gpu():
    """GPU y VRAM con nvidia-smi si existe. Lista vacía = no hay GPU."""
    if not shutil.which("nvidia-smi"):
        return []
    base = ["nvidia-smi", "--query-gpu=index,name,memory.total,memory.used,memory.free,driver_version"]
    for extra in (",compute_cap", ""):
        salida = _ejecutar_corto(base[:1] + [base[1] + extra, "--format=csv,noheader,nounits"])
        if salida:
            gpus = parsear_nvidia_smi(salida)
            if gpus:
                return gpus
    salida = _ejecutar_corto(["nvidia-smi", "-L"])
    gpus = []
    for linea in (salida or "").splitlines():
        m = re.match(r"GPU (\d+): (.+?) \(UUID", linea)
        if m:
            gpus.append({"i": int(m.group(1)), "modelo": m.group(2), "vram_total_mb": None,
                         "vram_libre_mb": None, "controlador": None, "cc": None})
    return gpus


class _MemoriaWindows(ctypes.Structure):
    _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong)]


def _ram_windows():
    try:
        m = _MemoriaWindows()
        m.dwLength = ctypes.sizeof(m)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)):
            return {"total_mb": _mib(m.ullTotalPhys), "libre_mb": _mib(m.ullAvailPhys),
                    "swap_mb": _mib(m.ullTotalPageFile - m.ullTotalPhys)}
    except Exception:
        pass
    return {"total_mb": None, "libre_mb": None, "swap_mb": None}


def _cpu_windows():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as k:
            nombre = winreg.QueryValueEx(k, "ProcessorNameString")[0]
            try:
                mhz = int(winreg.QueryValueEx(k, "~MHz")[0])
            except Exception:
                mhz = None
            return str(nombre).strip(), mhz
    except Exception:
        return None, None


def _sysctl(clave):
    salida = _ejecutar_corto(["sysctl", "-n", clave])
    return salida.strip() if salida else None


def medir_so():
    sistema = platform.system() or None
    arq = normalizar_arquitectura(platform.machine())
    version = None
    if sistema == "Linux":
        os_rel = parsear_os_release(_leer("/etc/os-release"))
        version = os_rel.get("PRETTY_NAME") or os_rel.get("VERSION")
    elif sistema == "Windows":
        version = "Windows " + (platform.release() or "") + " " + (platform.version() or "")
    elif sistema == "Darwin":
        version = "macOS " + (platform.mac_ver()[0] or "")
    return {"nombre": sistema, "version": (version or "").strip() or None, "kernel": platform.release() or None,
            "arq": arq}


def medir_cpu():
    sistema = platform.system()
    modelo, mhz, hilos = None, None, os.cpu_count()
    usables = hilos
    limite_cgroup = None
    if sistema == "Linux":
        info = parsear_cpuinfo(_leer("/proc/cpuinfo"))
        modelo = info["modelo"]
        if not modelo:
            lscpu = _ejecutar_corto(["lscpu"])
            for linea in (lscpu or "").splitlines():
                if linea.lower().startswith("model name"):
                    modelo = linea.split(":", 1)[1].strip()
        mhz_txt = re.search(r"cpu MHz\s*:\s*([\d.]+)", _leer("/proc/cpuinfo") or "")
        mhz = int(float(mhz_txt.group(1))) if mhz_txt else None
        try:
            usables = len(os.sched_getaffinity(0))
        except (AttributeError, OSError):
            usables = hilos
        limite_cgroup = parsear_cgroup_cpu_max(_leer("/sys/fs/cgroup/cpu.max"))
    elif sistema == "Windows":
        modelo, mhz = _cpu_windows()
    elif sistema == "Darwin":
        modelo = _sysctl("machdep.cpu.brand_string")
    if not modelo:
        modelo = platform.processor() or None
    nucleos_fisicos = None
    if sistema == "Darwin":
        try:
            nucleos_fisicos = int(_sysctl("hw.physicalcpu"))
        except (TypeError, ValueError):
            pass
    return {"modelo": modelo, "nucleos_logicos": hilos, "nucleos_usables": usables,
            "nucleos_fisicos": nucleos_fisicos, "limite_cgroup_nucleos": limite_cgroup, "frecuencia_mhz": mhz}


def medir_ram():
    sistema = platform.system()
    if sistema == "Linux":
        r = parsear_meminfo(_leer("/proc/meminfo"))
        limite = parsear_cgroup_memoria(_leer("/sys/fs/cgroup/memory.max"))
        r["limite_cgroup_mb"] = limite
        if limite is not None and r["total_mb"] is not None:
            r["total_mb"] = min(r["total_mb"], limite)
            if r["libre_mb"] is not None:
                r["libre_mb"] = min(r["libre_mb"], limite)
        return r
    if sistema == "Windows":
        r = _ram_windows()
    elif sistema == "Darwin":
        r = {"total_mb": None, "libre_mb": None, "swap_mb": None}
        try:
            r["total_mb"] = _mib(int(_sysctl("hw.memsize")))
        except (TypeError, ValueError):
            pass
        vm = _ejecutar_corto(["vm_stat"]) or ""
        tam = re.search(r"page size of (\d+) bytes", vm)
        libres = re.search(r"Pages free:\s+(\d+)", vm)
        inactivas = re.search(r"Pages inactive:\s+(\d+)", vm)
        if tam and libres:
            paginas = int(libres.group(1)) + (int(inactivas.group(1)) if inactivas else 0)
            r["libre_mb"] = _mib(paginas * int(tam.group(1)))
    else:
        r = {"total_mb": None, "libre_mb": None, "swap_mb": None}
    r["limite_cgroup_mb"] = None
    return r


def medir_disco(ruta=None):
    ruta = ruta or os.getcwd()
    try:
        total, _usado, libre = shutil.disk_usage(ruta)
        return {"ruta": os.path.basename(ruta.rstrip("/\\")) or "/", "total_mb": _mib(total), "libre_mb": _mib(libre)}
    except OSError:
        return {"ruta": None, "total_mb": None, "libre_mb": None}


def detectar_proveedor(env=None, existe=os.path.exists):
    """Autodetección por variables de entorno (06 sección 5.2). Devuelve (detectado, referencias)."""
    env = os.environ if env is None else env
    if env.get("GITHUB_ACTIONS") == "true":
        return "github-actions", {
            "repositorio": env.get("GITHUB_REPOSITORY"), "run_id": env.get("GITHUB_RUN_ID"),
            "run_attempt": _entero(env.get("GITHUB_RUN_ATTEMPT")), "job": env.get("GITHUB_JOB"),
            "runner_nombre": env.get("RUNNER_NAME"), "entorno": env.get("RUNNER_ENVIRONMENT"),
            "codespace": None, "kernel": None}
    if env.get("CODESPACES") == "true":
        return "codespaces", {"codespace": env.get("CODESPACE_NAME"), "repositorio": env.get("GITHUB_REPOSITORY"),
                              "run_id": None, "run_attempt": None, "job": None, "runner_nombre": None,
                              "entorno": None, "kernel": None}
    if existe("/kaggle/working") or any(k.startswith("KAGGLE_") for k in env):
        return "kaggle", {"kernel": env.get("KAGGLE_URL_BASE") or None, "codespace": None, "repositorio": None,
                          "run_id": None, "run_attempt": None, "job": None, "runner_nombre": None, "entorno": None}
    return "desconocido", {"repositorio": None, "run_id": None, "run_attempt": None, "job": None,
                           "runner_nombre": None, "entorno": None, "codespace": None, "kernel": None}


def _entero(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None


def calcular_duracion_max(proveedor, env=None):
    """Límite del proveedor con margen; PANEL_DURACION_MAX_S manda si es menor."""
    env = os.environ if env is None else env
    base = DURACION_PROVEEDOR_S.get(proveedor, DURACION_DEFECTO_S)
    pedido = _entero(env.get("PANEL_DURACION_MAX_S"))
    fuente = "documentacion:" + proveedor if proveedor in DURACION_PROVEEDOR_S else "por-defecto"
    if pedido and 0 < pedido < base:
        return pedido, "panel"
    return base, fuente


def medir_hardware(proveedor_id=None, env=None, ruta_disco=None):
    """Informe de hardware de 06 §5.2. Todo medido; lo que no se pudo medir queda en None."""
    env = os.environ if env is None else env
    detectado, ref = detectar_proveedor(env)
    duracion, fuente = calcular_duracion_max(proveedor_id or detectado, env)
    return {
        "proveedor": {"id": proveedor_id or detectado, "detectado": detectado,
                      "entorno": ref.pop("entorno", None), "region": None, "ref": ref},
        "so": medir_so(),
        "cpu": medir_cpu(),
        "ram": medir_ram(),
        "gpu": medir_gpu(),
        "disco": medir_disco(ruta_disco),
        "limites": {"duracion_max_s": duracion, "duracion_max_fuente": fuente,
                    "arranque_epoch": int(time.time()), "cuota_semana_s": None},
    }


# --- Mediciones del latido ---------------------------------------------------------------

def parsear_proc_stat(texto):
    """Primera línea de /proc/stat -> (ocupado, total) en ticks."""
    for linea in (texto or "").splitlines():
        if linea.startswith("cpu "):
            v = [int(x) for x in linea.split()[1:9] if x.isdigit()]
            if len(v) >= 4:
                inactivo = v[3] + (v[4] if len(v) > 4 else 0)
                total = sum(v)
                return total - inactivo, total
    return None


def cpu_pct_entre(a, b):
    """Porcentaje de CPU entre dos lecturas (ocupado, total)."""
    if not a or not b or b[1] <= a[1]:
        return None
    return max(0, min(100, int(round(100.0 * (b[0] - a[0]) / (b[1] - a[1])))))


class _FileTime(ctypes.Structure):
    _fields_ = [("bajo", ctypes.c_ulong), ("alto", ctypes.c_ulong)]


def _leer_cpu_ticks():
    sistema = platform.system()
    if sistema == "Linux":
        return parsear_proc_stat(_leer("/proc/stat"))
    if sistema == "Windows":
        try:
            ocio, kern, usr = _FileTime(), _FileTime(), _FileTime()
            if ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(ocio), ctypes.byref(kern), ctypes.byref(usr)):
                f = lambda t: (t.alto << 32) | t.bajo
                total = f(kern) + f(usr)  # kernel ya incluye el tiempo ocioso
                return total - f(ocio), total
        except Exception:
            pass
    return None


class Medidor:
    """Mide cpu, ram y disco para cada latido."""

    def __init__(self, ruta_disco=None):
        self.ruta_disco = ruta_disco
        self._ultimo = _leer_cpu_ticks()

    def medir(self):
        ahora = _leer_cpu_ticks()
        cpu = cpu_pct_entre(self._ultimo, ahora)
        self._ultimo = ahora
        ram = medir_ram()
        disco = medir_disco(self.ruta_disco)
        gpu = []
        for g in medir_gpu():
            gpu.append({"i": g["i"], "vram_libre_mb": g.get("vram_libre_mb")})
        return {"cpu_pct": cpu, "ram_libre_mb": ram.get("libre_mb"), "disco_libre_mb": disco.get("libre_mb"),
                "gpu": gpu}


# --------------------------------------------------------------------------------------
# Cliente HTTP firmado
# --------------------------------------------------------------------------------------

class Sesion:
    """Estado de firma: clave, contador de secuencia y corrección de la hora del panel."""

    def __init__(self, id_maquina, clave, desfase_s=0.0, seq_inicial=0):
        self.id_maquina = id_maquina
        self.clave = clave
        self.desfase_s = desfase_s
        self._seq = seq_inicial
        self._cerrojo = threading.Lock()
        self.politica = {}

    def siguiente_seq(self):
        with self._cerrojo:
            self._seq += 1
            return self._seq

    def hora(self):
        return int(time.time() + self.desfase_s)

    def corregir(self, hora_panel):
        self.desfase_s = float(hora_panel) - time.time()


class Cliente:
    def __init__(self, panel_url, dormir=time.sleep, timeout=20):
        self.panel_url = panel_url.rstrip("/")
        self.dormir = dormir
        self.timeout = timeout
        self.cerrar = threading.Event()  # activada por señales: no más reintentos largos

    def _http(self, metodo, ruta, cuerpo, cabeceras):
        peticion = urllib.request.Request(self.panel_url + ruta, data=cuerpo, method=metodo, headers=cabeceras)
        try:
            with urllib.request.urlopen(peticion, timeout=self.timeout) as r:
                return r.status, dict(r.headers.items()), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers.items()), e.read()
        except (urllib.error.URLError, OSError, TimeoutError):
            return 0, {}, b""

    def ping(self):
        """GET /api/ping sin firma. Devuelve (desfase_s, latencia_ms, cuerpo)."""
        t0 = time.time()
        codigo, _cab, cuerpo = self._http("GET", "/api/ping", None, {"Accept": "application/json"})
        t1 = time.time()
        if codigo != 200:
            raise Transitorio("ping %s" % codigo)
        datos = json.loads(cuerpo.decode("utf-8"))
        hora = datos.get("hora_panel")
        desfase = (float(hora) - (t0 + t1) / 2.0) if hora is not None else 0.0
        return desfase, int((t1 - t0) * 1000), datos

    def llamar(self, sesion, metodo, ruta, cuerpo_dic, clave=None, id_cabecera=None, verificar_respuesta=False,
               max_intentos=8, tope_s=None, seq=None):
        """Petición firmada con reintentos (06 sección 12, función `llamar`).

        - 5xx, 429 y fallos de red: espera exponencial con jitter, hasta `max_intentos`
          (o hasta `tope_s` segundos de reintentos si se indica).
        - 401 hora_fuera_de_ventana: corrige el desfase y repite una vez.
        - 401 firma_invalida (2 veces), 410 y 409 sesion_revocada: Fatal.
        """
        cuerpo = json.dumps(cuerpo_dic, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        clave = clave if clave is not None else sesion.clave
        id_cabecera = id_cabecera or sesion.id_maquina
        inicio = time.time()
        n = 0
        firmas_malas = 0
        hora_corregida = False
        while True:
            seq_usado = seq if seq is not None else sesion.siguiente_seq()
            nonce = secrets.token_hex(16)
            ts = sesion.hora()
            cabeceras = {
                "Content-Type": "application/json", "Accept": "application/json",
                "X-Maq-Id": id_cabecera, "X-Maq-Ts": str(ts), "X-Maq-Nonce": nonce, "X-Maq-Seq": str(seq_usado),
                "X-Maq-Firma": firmar(clave, metodo, ruta, ts, nonce, seq_usado, cuerpo),
            }
            codigo, cab, resp = self._http(metodo, ruta, cuerpo, cabeceras)
            datos = None
            if resp:
                try:
                    datos = json.loads(resp.decode("utf-8"))
                except ValueError:
                    datos = None
            if 200 <= codigo < 300:
                if verificar_respuesta:
                    recibida = {k.lower(): v for k, v in cab.items()}.get("x-panel-firma", "")
                    esperada = firma_respuesta(clave, nonce, resp)
                    if not hmac.compare_digest(recibida.lower(), esperada):
                        raise Fatal("firma de respuesta inválida")
                return datos if isinstance(datos, dict) else {}
            error = (datos or {}).get("error", {}) if isinstance(datos, dict) else {}
            cod = error.get("codigo", "")
            if codigo == 401 and cod == "hora_fuera_de_ventana" and not hora_corregida:
                hora_corregida = True
                if isinstance(datos, dict) and datos.get("hora_panel") is not None:
                    sesion.corregir(datos["hora_panel"])
                continue
            if codigo == 401 and cod == "oidc_invalido":
                raise Fatal("401 oidc_invalido")
            if codigo == 401:
                firmas_malas += 1
                if firmas_malas >= 2:
                    raise Fatal("401 %s" % (cod or "firma_invalida"))
                continue
            if codigo == 410 or (codigo == 409 and cod == "sesion_revocada"):
                raise Fatal("%s %s" % (codigo, cod))
            if codigo == 409 and cod == "repeticion":
                return {"ok": True, "repeticion": True}
            reintentable = codigo == 0 or codigo == 429 or codigo >= 500
            if not reintentable:
                raise Rechazado(codigo, cod, error.get("mensaje", ""))
            n += 1
            if tope_s is not None:
                if time.time() - inicio > tope_s or self.cerrar.is_set():
                    raise Transitorio("sin respuesta del panel tras %d s" % tope_s)
            elif n > max_intentos:
                raise Transitorio("sin respuesta del panel tras %d intentos" % max_intentos)
            espera = espera_reintento(n)
            if codigo == 429 and error.get("reintentar_en_s"):
                espera = max(espera, float(error["reintentar_en_s"]))
            self.dormir(espera)


# --------------------------------------------------------------------------------------
# Spool: resultados pendientes de reenviar si el panel no responde
# --------------------------------------------------------------------------------------

class Spool:
    def __init__(self, carpeta):
        self.carpeta = carpeta

    def guardar(self, nombre, ruta, cuerpo):
        os.makedirs(self.carpeta, exist_ok=True)
        archivo = os.path.join(self.carpeta, re.sub(r"[^A-Za-z0-9_.-]", "_", nombre) + ".json")
        with open(archivo, "w", encoding="utf-8") as f:
            json.dump({"ruta": ruta, "cuerpo": cuerpo}, f)
        return archivo

    def pendientes(self):
        if not os.path.isdir(self.carpeta):
            return []
        return sorted(os.path.join(self.carpeta, n) for n in os.listdir(self.carpeta) if n.endswith(".json"))

    @staticmethod
    def leer(archivo):
        with open(archivo, "r", encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def borrar(archivo):
        try:
            os.remove(archivo)
        except OSError:
            pass


# --------------------------------------------------------------------------------------
# Ejecución de tareas
# --------------------------------------------------------------------------------------

def entorno_limpio(extra=None):
    """Entorno de los subprocesos: sin PANEL_*, sin ACTIONS_*, sin claves."""
    env = {k: v for k, v in os.environ.items() if k in ENTORNO_PERMITIDO}
    env["CI"] = "true"
    env["LC_ALL"] = env.get("LC_ALL", "C.UTF-8")
    if extra:
        env.update(extra)
    return env


def resolver_ruta_repo(raiz, subruta):
    """Devuelve la carpeta de trabajo dentro del repo o lanza ValueError si se sale de él."""
    raiz_real = os.path.realpath(raiz)
    if not subruta:
        return raiz_real
    if os.path.isabs(subruta) or re.search(r"(^|[\\/])\.\.($|[\\/])", subruta) or "\x00" in subruta:
        raise ValueError("ruta fuera del repo")
    destino = os.path.realpath(os.path.join(raiz_real, subruta))
    if destino != raiz_real and not destino.startswith(raiz_real + os.sep):
        raise ValueError("ruta fuera del repo")
    if not os.path.isdir(destino):
        raise ValueError("la ruta no existe en el repo")
    return destino


def construir_comando(nombre):
    """Convierte la clave del panel en lista de argumentos. Solo claves de la lista cerrada."""
    if not isinstance(nombre, str) or nombre not in COMANDOS_PERMITIDOS:
        raise ValueError("comando no permitido")
    argv = list(COMANDOS_PERMITIDOS[nombre])
    if argv[0] == "python3":
        argv[0] = sys.executable  # el mismo Python que ejecuta al agente (evita alias de tienda en Windows)
    return argv


def ejecutar_comando(argv, cwd, tiempo_s, redactor=None, env=None):
    """Ejecuta con shell=False, entorno limpio y tiempo máximo. Devuelve (código, salida)."""
    ejecutable = shutil.which(argv[0], path=(env or {}).get("PATH")) or shutil.which(argv[0])
    if not ejecutable:
        return 127, "no se encontró el programa: %s" % argv[0]
    argv = [ejecutable] + argv[1:]
    kw = {"cwd": cwd, "env": env or entorno_limpio(), "stdout": subprocess.PIPE, "stderr": subprocess.STDOUT,
          "shell": False}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kw["start_new_session"] = True
    try:
        proc = subprocess.Popen(argv, **kw)
    except OSError as e:
        return 126, "no se pudo lanzar: %s" % e
    try:
        salida, _ = proc.communicate(timeout=tiempo_s)
        codigo = proc.returncode
    except subprocess.TimeoutExpired:
        _matar(proc)
        salida, _ = proc.communicate()
        codigo = 124
    texto = (salida or b"")[-MAX_SALIDA_BYTES:].decode("utf-8", errors="replace")
    if codigo == 124:
        texto += "\n[tiempo máximo agotado]"
    return codigo, (redactor.limpiar(texto) if redactor else texto)


def _matar(proc):
    try:
        if os.name == "nt":
            proc.kill()
        else:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass


def tarea_humo(tarea, hardware, esperar=None):
    """Prueba de humo: espera `dormir_s` (los latidos siguen), mide y devuelve el hardware real."""
    entrada = ((tarea.get("entrada") or {}).get("json")) or {}
    try:
        dormir_s = max(0.0, min(60.0, float(entrada.get("dormir_s") or 0)))
    except (TypeError, ValueError):
        dormir_s = 0.0
    if esperar and dormir_s:
        if esperar(dormir_s) == "cancelada":
            return {"estado": "cancelada", "clase_error": None, "resumen": "Cancelada durante la espera", "datos": {}}
    return {"estado": "hecha", "clase_error": None,
            "resumen": "Humo correcto: %s hilos, %s MiB de RAM, %s MiB de disco libre"
                       % (hardware["cpu"]["nucleos_logicos"], hardware["ram"]["total_mb"],
                          hardware["disco"]["libre_mb"]),
            "datos": {"tipo": "humo", "trabajo": entrada.get("trabajo"), "hardware": hardware,
                      "python": platform.python_version(), "dormido_s": dormir_s}}


def tarea_comando_repo(tarea, raiz_repo, redactor):
    entrada = ((tarea.get("entrada") or {}).get("json")) or {}
    limites = tarea.get("limites") or {}
    try:
        argv = construir_comando(entrada.get("comando"))
        cwd = resolver_ruta_repo(raiz_repo, entrada.get("ruta"))
    except ValueError as e:
        return {"estado": "fallida", "clase_error": "permanente", "resumen": "Rechazado: %s" % e,
                "datos": {"tipo": "comando-repo"}}
    tiempo = min(int(limites.get("duracion_max_s") or 600), 3300)
    t0 = time.time()
    codigo, salida = ejecutar_comando(argv, cwd, tiempo, redactor)
    ok = codigo == 0
    return {"estado": "hecha" if ok else "fallida", "clase_error": None if ok else "permanente",
            "resumen": "%s %s (código %d)" % (entrada.get("comando"), "correcto" if ok else "falló", codigo),
            "datos": {"tipo": "comando-repo", "comando": entrada.get("comando"), "codigo_salida": codigo,
                      "duracion_s": round(time.time() - t0, 2), "salida_final": salida[-4000:]}}


def ejecutar_tarea(tarea, hardware, raiz_repo, redactor, esperar=None):
    """Despacha por contenido de la entrada. Solo hay dos clases; cualquier otra se rechaza sin ejecutar nada."""
    entrada = ((tarea.get("entrada") or {}).get("json")) or {}
    if entrada.get("prueba_humo"):
        return tarea_humo(tarea, hardware, esperar)
    if "comando" in entrada:
        return tarea_comando_repo(tarea, raiz_repo, redactor)
    return {"estado": "rechazada", "clase_error": "permanente",
            "resumen": "Entrada de tarea desconocida (tipo %s)" % redactor.limpiar(str(tarea.get("tipo"))),
            "datos": {}}


# --------------------------------------------------------------------------------------
# Agente
# --------------------------------------------------------------------------------------

class Agente:
    def __init__(self, cfg, dormir=time.sleep):
        self.cfg = cfg
        self.redactor = Redactor([cfg.get("ticket")])
        self.cliente = Cliente(cfg["panel_url"], dormir=dormir)
        self.dormir = dormir
        self.sesion = None
        self.hardware = None
        self.estado = {"estado": "inactiva", "id_tarea": None, "intento": 1, "progreso": None}
        self.cerrar = threading.Event()
        self.motivo = "sin_trabajo"
        self.drenando = False
        self.cancelar_tarea = set()
        self.hechas = 0
        self.fallidas = 0
        self.t_inicio = time.time()
        self.spool = Spool(cfg["spool_dir"])
        self.medidor = Medidor(cfg.get("repo_dir"))
        self.ultimo_latido_ok = time.time()
        self._hilo_latido = None
        self._parar_latidos = threading.Event()
        self.orden_id = None
        self.pendientes_latido = []     # tareas que llegaron en la respuesta de un latido
        self._cerrojo_tareas = threading.Lock()
        self._vistas = set()            # (id_tarea, intento) ya aceptadas: un reclamo repetido no se ejecuta dos veces
        self._proxima_s = None

    # --- salida mínima por stdout: el log de Actions es público ---
    def decir(self, texto):
        print(self.redactor.limpiar(texto), flush=True)

    # --- registro ---
    def registrar(self):
        cfg = self.cfg
        proveedor = cfg["proveedor"]
        enmascarar(cfg.get("ticket"), proveedor)
        try:
            desfase, latencia, _ = self.cliente.ping()
        except Transitorio:
            desfase, latencia = 0.0, None
        self.hardware = medir_hardware(proveedor, ruta_disco=cfg.get("repo_dir"))
        hw = self.hardware
        cuerpo = {
            "v": PROTOCOLO,
            "agente": {"version": VERSION, "sha256": sha256_archivo(__file__),
                       "python": platform.python_version()},
            "proveedor": hw["proveedor"],
            "hora": {"utc": int(time.time() + desfase), "desfase_ms": int(desfase * 1000)},
            "so": hw["so"], "cpu": hw["cpu"], "ram": hw["ram"], "gpu": hw["gpu"], "disco": hw["disco"],
            "red": {"saliente_ok": True, "latencia_panel_ms": latencia},
            "limites": {"duracion_max_s": hw["limites"]["duracion_max_s"]},
            "manifiesto": self.manifiesto(),
        }
        oidc = pedir_oidc(cfg["panel_url"]) if proveedor == "github-actions" else None
        if oidc:
            enmascarar(oidc, proveedor)
            self.redactor.agregar(oidc)
            cuerpo["oidc"] = oidc
        id_cab, secreto = cfg["ticket"].split(".", 1)
        sesion_ticket = Sesion(id_cab, secreto, desfase_s=desfase)
        resp = self.cliente.llamar(sesion_ticket, "POST", "/api/maquina/registro", cuerpo, clave=secreto,
                                   id_cabecera=id_cab, seq=1)
        s = resp.get("sesion") or {}
        if not resp.get("id_maquina") or not s.get("clave"):
            raise Fatal("respuesta de registro incompleta")
        enmascarar(s["clave"], proveedor)
        self.redactor.agregar(s["clave"])
        if resp.get("hora_panel") is not None:
            desfase = float(resp["hora_panel"]) - time.time()
        self.orden_id = resp.get("orden_id")
        if self.orden_id and self.orden_id != cfg["order_id"]:
            raise Fatal("el ticket es de otra orden")
        self.sesion = Sesion(resp["id_maquina"], s["clave"], desfase_s=desfase)
        self.sesion.politica = resp.get("politica") or {}
        self.decir("registrada %s" % resp["id_maquina"])

    def manifiesto(self):
        ram = (self.hardware or {}).get("ram", {})
        activo = ram.get("total_mb") is not None
        return {
            "oficios": [{"oficio": OFICIO_FORJA, "version": VERSION, "activo": activo,
                         "tipos": list(TIPOS_FORJA), "paralelas": 1}],
            "max_tareas_paralelas": 1,
            "autoproteccion": {"ram_reserva_mb": 600, "disco_reserva_mb": 1024,
                               "idle_salida_s": self.idle_s()},
        }

    def idle_s(self):
        if self.cfg.get("idle_s") is not None:
            return self.cfg["idle_s"]
        return min(90, int((self.sesion.politica if self.sesion else {}).get("idle_salida_s", 90)))

    # --- latidos ---
    def _bucle_latidos(self):
        while not self._parar_latidos.is_set():
            intervalo = self._proxima_s or float(self.sesion.politica.get("intervalo_latido_s", 20))
            if self._parar_latidos.wait(min(45.0, intervalo)):
                break
            self.latido()

    def libre(self):
        ram = medir_ram()
        disco = medir_disco(self.cfg.get("repo_dir"))
        return {"ram_mb": ram.get("libre_mb"), "disco_mb": disco.get("libre_mb"), "vram_mb": 0}

    def latido(self):
        ocupada = self.estado["estado"] == "ocupada"
        estado = "drenando" if self.drenando else self.estado["estado"]
        cuerpo = {"v": PROTOCOLO, "estado": estado, "id_tarea": self.estado["id_tarea"],
                  "intento": self.estado["intento"], "progreso": self.estado["progreso"],
                  "metricas": self.medidor.medir(),
                  "restante_s": max(0, int(self.cfg["duracion_max_s"] - (time.time() - self.t_inicio))),
                  "libre": self.libre(), "paralelas_libres": 0 if (ocupada or self.drenando) else 1}
        try:
            resp = self.cliente.llamar(self.sesion, "POST", "/api/maquina/latido", cuerpo,
                                       verificar_respuesta=True, max_intentos=3)
        except Fatal as e:
            self.decir("latido fatal: %s" % e)
            self.motivo = "error_fatal"
            self.cerrar.set()
            return None
        except (Transitorio, Rechazado):
            return None
        self.ultimo_latido_ok = time.time()
        if resp.get("proxima_s"):
            self._proxima_s = float(resp["proxima_s"])
        self.aplicar_ordenes(resp.get("ordenes") or [])
        if resp.get("tarea"):
            with self._cerrojo_tareas:
                self.pendientes_latido.append(resp["tarea"])
        return resp

    def aplicar_ordenes(self, ordenes):
        for o in ordenes:
            nombre = o.get("orden")
            if nombre == "cancelar_tarea":
                self.cancelar_tarea.add(o.get("id_tarea"))
            elif nombre == "parar":
                self.drenando = True
                self.motivo = "parada_por_panel"
            elif nombre == "abortar":
                self.motivo = "abortada"
                self.cerrar.set()
            elif nombre == "revocada":
                self.motivo = "revocada"
                self.cerrar.set()
                self.cliente.cerrar.set()

    # --- bucle principal ---
    def pedir_tarea(self):
        cuerpo = {"v": PROTOCOLO, "estado": "inactiva", "libre": self.libre(), "paralelas_libres": 1}
        return self.cliente.llamar(self.sesion, "POST", "/api/maquina/tarea", cuerpo, verificar_respuesta=True)

    def aceptar(self, tarea):
        """True la primera vez que se ve (id_tarea, intento). El panel devuelve la misma tarea si se repite el reclamo."""
        clave = (tarea.get("id_tarea"), tarea.get("intento", 1))
        with self._cerrojo_tareas:
            if clave in self._vistas:
                return False
            self._vistas.add(clave)
            return True

    def siguiente_tarea(self):
        with self._cerrojo_tareas:
            traidas, self.pendientes_latido = self.pendientes_latido, []
        for t in traidas:
            if self.aceptar(t):
                return t, 5
        resp = self.pedir_tarea()
        t = resp.get("tarea")
        if t and self.aceptar(t):
            return t, 5
        return None, float(resp.get("reintentar_en_s") or 5)

    def ciclo(self):
        """Pide tareas de esta orden hasta que no haya más: entonces sale (nunca espera trabajo)."""
        plazo = self.cfg["duracion_max_s"] - 900
        sin_trabajo_desde = time.time()
        while not self.cerrar.is_set() and not self.drenando:
            if time.time() - self.t_inicio > max(plazo, 60):
                self.motivo = "plazo"
                break
            if time.time() - self.ultimo_latido_ok > 600:
                self.motivo = "sin_panel"
                break
            tarea, espera = self.siguiente_tarea()
            if tarea:
                sin_trabajo_desde = time.time()
                self.procesar(tarea)
                continue
            if time.time() - sin_trabajo_desde >= self.idle_s():
                self.motivo = "sin_trabajo"
                break
            self.dormir(min(5.0, espera) * (0.75 + 0.5 * random.random()))

    def esperar(self, segundos):
        """Espera troceada (los latidos siguen en su hilo). Devuelve 'cancelada' si el panel cancela la tarea."""
        fin = time.time() + segundos
        while time.time() < fin:
            if self.cerrar.is_set() or self.estado["id_tarea"] in self.cancelar_tarea:
                return "cancelada"
            self.dormir(min(0.5, max(0.0, fin - time.time())))
        return "ok"

    def procesar(self, tarea):
        id_tarea = tarea.get("id_tarea")
        intento = tarea.get("intento", 1)
        self.estado.update({"estado": "ocupada", "id_tarea": id_tarea, "intento": intento,
                            "progreso": {"pct": 0, "fase": "iniciando", "texto": ""}})
        self.decir("tarea %s iniciada" % id_tarea)
        t0 = time.time()
        orden_tarea = tarea.get("id_orden")
        permitidos = (self.sesion.politica.get("oficios_permitidos") or list(OFICIOS_PERMITIDOS))
        if orden_tarea is not None and orden_tarea != self.cfg["order_id"]:
            res = {"estado": "rechazada_politica", "clase_error": "politica",
                   "resumen": "La tarea es de otra orden", "datos": {}}
        elif tarea.get("oficio") not in OFICIOS_PERMITIDOS or tarea.get("oficio") not in permitidos:
            res = {"estado": "rechazada_politica", "clase_error": "politica",
                   "resumen": "Oficio no permitido: %s" % self.redactor.limpiar(str(tarea.get("oficio"))),
                   "datos": {}}
        elif tarea.get("tipo") not in TIPOS_FORJA:
            res = {"estado": "rechazada_politica", "clase_error": "politica",
                   "resumen": "Tipo no permitido: %s" % self.redactor.limpiar(str(tarea.get("tipo"))), "datos": {}}
        elif id_tarea in self.cancelar_tarea:
            res = {"estado": "cancelada", "clase_error": None, "resumen": "Cancelada por el panel", "datos": {}}
        else:
            try:
                res = ejecutar_tarea(tarea, self.hardware, self.cfg["repo_dir"], self.redactor, self.esperar)
            except Exception as e:  # una tarea que explota no tumba al agente
                res = {"estado": "fallida", "clase_error": "transitorio",
                       "resumen": self.redactor.limpiar("Error del agente: %s" % e), "datos": {}}
        duracion = round(time.time() - t0, 2)
        if res["estado"] == "hecha":
            self.hechas += 1
        else:
            self.fallidas += 1
        self.estado.update({"estado": "inactiva", "id_tarea": None, "progreso": None})
        cuerpo = {"v": PROTOCOLO, "id_tarea": id_tarea, "intento": intento, "estado": res["estado"],
                  "clase_error": res.get("clase_error"), "resumen": res.get("resumen"), "datos": res.get("datos", {}),
                  "requisitos_reales": None, "metricas": {"duracion_s": duracion}}
        self.enviar_garantizado("resultado-%s-%s" % (id_tarea, intento), "/api/maquina/resultado", cuerpo)
        self.decir("tarea %s terminada: %s" % (id_tarea, res["estado"]))

    def enviar_garantizado(self, nombre, ruta, cuerpo):
        """resultado y cierre: se guardan en disco y se reintentan hasta 15 min (06 sección 9.2)."""
        archivo = self.spool.guardar(nombre, ruta, cuerpo)
        try:
            resp = self.cliente.llamar(self.sesion, "POST", ruta, cuerpo, tope_s=900)
            self.spool.borrar(archivo)
            if (resp.get("siguiente") == "parar") and ruta.endswith("/resultado"):
                self.drenando = True
            return resp
        except Rechazado as e:
            # 409 intento_obsoleto / resultado_distinto: se descarta y se sigue
            self.spool.borrar(archivo)
            self.decir("resultado descartado por el panel (%s)" % e.codigo)
        except Transitorio:
            self.decir("sin panel: %s queda guardado para reenviar" % nombre)
        return None

    def reenviar_pendientes(self):
        for archivo in self.spool.pendientes():
            try:
                dato = self.spool.leer(archivo)
                self.cliente.llamar(self.sesion, "POST", dato["ruta"], dato["cuerpo"], max_intentos=3)
                self.spool.borrar(archivo)
            except (Transitorio, Rechazado, ValueError, KeyError):
                continue
            except Fatal:
                break

    def cierre(self):
        self._parar_latidos.set()
        cuerpo = {"v": PROTOCOLO, "motivo": self.motivo, "codigo_salida": 1 if self.motivo == "error_fatal" else 0,
                  "resumen": {"tareas_hechas": self.hechas, "tareas_fallidas": self.fallidas}}
        if self.sesion and self.motivo not in ("revocada",):
            self.enviar_garantizado("cierre", "/api/maquina/cierre", cuerpo)
            self.reenviar_pendientes()

    def ejecutar(self):
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, lambda *_: (setattr(self, "motivo", "cancelada"), self.cerrar.set(),
                                                self.cliente.cerrar.set()))
            except (ValueError, OSError):
                pass
        codigo = 0
        try:
            self.registrar()
            self._hilo_latido = threading.Thread(target=self._bucle_latidos, daemon=True)
            self._hilo_latido.start()
            self.ciclo()
        except Fatal as e:
            self.decir("error fatal: %s" % e)
            self.motivo = "error_fatal"
            codigo = 1
        except (Transitorio, Rechazado) as e:
            self.decir("el panel no respondió: %s" % e)
            self.motivo = "error_fatal"
            codigo = 1
        finally:
            try:
                self.cierre()
            except Exception as e:
                self.decir("cierre incompleto: %s" % e)
        if self.motivo == "error_fatal":
            codigo = 1
        return codigo


def sha256_archivo(ruta):
    try:
        with open(ruta, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def pedir_oidc(panel_url, env=None, abrir=urllib.request.urlopen):
    """Token OIDC del job de GitHub Actions (aud = PANEL_URL). None si no está disponible."""
    env = os.environ if env is None else env
    url, token = env.get("ACTIONS_ID_TOKEN_REQUEST_URL"), env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not token:
        return None
    sep = "&" if "?" in url else "?"
    destino = url + sep + "audience=" + urllib.request.quote(panel_url, safe="")
    peticion = urllib.request.Request(destino, headers={"Authorization": "Bearer " + token,
                                                        "Accept": "application/json"})
    try:
        with abrir(peticion, timeout=20) as r:
            return json.loads(r.read().decode("utf-8")).get("value")
    except Exception:
        return None


def leer_config(argv=None, env=None):
    env = os.environ if env is None else env
    p = argparse.ArgumentParser(description="Agente de máquina de Panel Nube")
    p.add_argument("--orden", default=env.get("PANEL_ORDEN") or env.get("PANEL_ORDER_ID"),
                   help="id de la orden (PANEL_ORDEN)")
    p.add_argument("--panel", default=env.get("PANEL_URL"), help="URL del panel (PANEL_URL)")
    a = p.parse_args(argv)
    ticket = env.get("PANEL_TICKET")
    if not a.panel or not a.orden:
        raise SystemExit("Falta PANEL_URL o PANEL_ORDEN")
    if not ticket:
        raise SystemExit("Falta la credencial: PANEL_TICKET")
    if not re.match(r"^tk_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$", ticket):
        raise SystemExit("PANEL_TICKET no tiene el formato tk_<id>.<secreto>")
    proveedor = env.get("PANEL_PROVEEDOR") or detectar_proveedor(env)[0]
    duracion, _ = calcular_duracion_max(proveedor, env)
    idle = _entero(env.get("PANEL_IDLE_S"))
    repo = env.get("PANEL_REPO_DIR") or env.get("GITHUB_WORKSPACE") or os.getcwd()
    return {"panel_url": a.panel, "order_id": a.orden, "ticket": ticket,
            "proveedor": proveedor, "duracion_max_s": duracion,
            "idle_s": None if idle is None else min(90, max(0, idle)),
            "repo_dir": repo,
            "spool_dir": env.get("PANEL_SPOOL_DIR") or os.path.join(
                env.get("RUNNER_TEMP") or tempfile.gettempdir(), "panel-spool")}


def main(argv=None):
    cfg = leer_config(argv)
    return Agente(cfg).ejecutar()


if __name__ == "__main__":
    sys.exit(main())
