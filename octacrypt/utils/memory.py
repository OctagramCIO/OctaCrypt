# octacrypt/utils/memory.py
#
# Utilidades de manejo de secretos en memoria.
#
# LIMITACION: Python no permite garantizar el borrado seguro de secretos.
# Los objetos `str` y `bytes` son inmutables y el recolector de basura puede
# dejar copias en memoria que no controlamos. Lo que SI podemos hacer es
# manipular los secretos en búferes mutables (`bytearray`) durante el menor
# tiempo posible y sobrescribirlos de forma best-effort al terminar.
#
# El núcleo nativo en Rust (en desarrollo) usa la crate `zeroize` para un
# borrado efectivo de los materiales de clave.

from __future__ import annotations


def zeroize(buf) -> None:
    """
    Sobrescribe de forma best-effort un búfer mutable (`bytearray`) con ceros.

    Solo actúa sobre `bytearray`/`memoryview` mutables; para `bytes` o `str`
    (inmutables) no hace nada, ya que no es posible modificarlos in situ.
    """
    if isinstance(buf, bytearray):
        buf[:] = b"\x00" * len(buf)
    elif isinstance(buf, memoryview) and not buf.readonly:
        buf[:] = b"\x00" * buf.nbytes
