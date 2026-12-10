# octacrypt/native.py
#
# Puente opcional al núcleo criptográfico nativo en Rust (`octacrypt_native`).
#
# El módulo nativo se construye con maturin (ver native/). Cuando está
# disponible, OctaCrypt lo usa para el borrado seguro de búferes mutables con
# la crate `zeroize`. Si no está instalado, la capa Python sigue funcionando
# con el mejor esfuerzo posible (ver utils/memory.py).

from __future__ import annotations

try:  # pragma: no cover - depende de si la extensión está construida
    import octacrypt_native as _native
except Exception:  # ImportError, OSError de carga, etc.
    _native = None

NATIVE_AVAILABLE = _native is not None


def is_available() -> bool:
    """True si el núcleo nativo en Rust está cargado."""
    return _native is not None


def version() -> str | None:
    """Versión del núcleo nativo, o None si no está disponible."""
    if _native is None:
        return None
    return getattr(_native, "__version__", None)


def secure_zeroize(buf) -> bool:
    """
    Sobrescribe con ceros un `bytearray` usando el núcleo Rust (`zeroize`).

    Returns:
        True si el borrado nativo se aplicó; False si el módulo nativo no
        está disponible o el búfer no es un `bytearray`.
    """
    if _native is None or not isinstance(buf, bytearray):
        return False
    _native.secure_zeroize(buf)
    return True
