# octacrypt/utils/memory.py
#
# Utilidades de manejo de secretos en memoria.
#
# LIMITACION: Python no permite garantizar el borrado seguro de secretos.
# Los objetos `str` y `bytes` son inmutables y el recolector de basura puede
# dejar copias en memoria que no controlamos. Lo que SI podemos hacer es
# manipular los secretos en búferes mutables (`bytearray`) durante el menor
# tiempo posible y sobrescribirlos al terminar.
#
# Si el núcleo nativo en Rust (`octacrypt_native`) está instalado, el borrado
# se delega en la crate `zeroize`, que impide que el compilador optimice la
# limpieza. Si no, se aplica un borrado best-effort en Python.

from __future__ import annotations

from octacrypt import native


def zeroize(buf) -> None:
    """
    Sobrescribe de forma segura un búfer mutable (`bytearray`) con ceros.

    Usa el núcleo nativo (`zeroize`) cuando está disponible y cae a un
    borrado en Python en caso contrario. Solo actúa sobre `bytearray` /
    `memoryview` mutables; para `bytes` o `str` (inmutables) no hace nada,
    ya que no es posible modificarlos in situ.
    """
    if isinstance(buf, bytearray):
        if native.secure_zeroize(buf):
            return
        buf[:] = b"\x00" * len(buf)
    elif isinstance(buf, memoryview) and not buf.readonly:
        buf[:] = b"\x00" * buf.nbytes
