//! Formato de sobre v0.5 de OctaCrypt.
//!
//! Layout binario (enteros big-endian):
//!   magic        4 bytes   "OCX1"
//!   version      1 byte    = 5
//!   algo_id      1 byte    algoritmo simetrico
//!   flags        1 byte    reservado (debe ser 0)
//!   reserved     1 byte    reservado (debe ser 0)
//!   aad_len      4 bytes   longitud del AAD
//!   aad          aad_len bytes
//!   nonce_len    1 byte    longitud del nonce (<= 32)
//!   nonce        nonce_len bytes
//!   ct           resto     ciphertext + tag (AEAD)
//!
//! La cabecera completa se utiliza como AAD del AEAD.
//! La autenticacion efectiva se verifica durante el descifrado.

pub const MAGIC: [u8; 4] = *b"OCX1";
pub const VERSION: u8 = 5;
pub const HEADER_FIXED_LEN: usize = 12;

// Limite operativo para los metadatos autenticados.
// Debe mantenerse coherente entre escritura y lectura.
pub const MAX_AAD_LEN: usize = 1024 * 1024;
pub const MAX_NONCE_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    AesGcm = 1,
    ChaCha20Poly1305 = 2,
}

impl Algo {
    pub fn from_id(id: u8) -> Result<Self, String> {
        match id {
            1 => Ok(Algo::AesGcm),
            2 => Ok(Algo::ChaCha20Poly1305),
            other => Err(format!("algo_id desconocido en sobre v0.5: {other}")),
        }
    }

    pub fn id(&self) -> u8 {
        match self {
            Algo::AesGcm => 1,
            Algo::ChaCha20Poly1305 => 2,
        }
    }
}

/// Construye la cabecera del sobre v0.5.
pub fn build_header(algo: Algo, nonce: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if nonce.len() > MAX_NONCE_LEN {
        return Err("El nonce no puede superar 32 bytes.".to_string());
    }

    if aad.len() > MAX_AAD_LEN {
        return Err("AAD demasiado grande.".to_string());
    }

    let capacity = HEADER_FIXED_LEN
        .checked_add(aad.len())
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(nonce.len()))
        .ok_or_else(|| "Longitud de cabecera desborda.".to_string())?;

    let mut header = Vec::with_capacity(capacity);

    header.extend_from_slice(&MAGIC);
    header.push(VERSION);
    header.push(algo.id());
    header.push(0); // flags
    header.push(0); // reserved
    header.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    header.extend_from_slice(aad);
    header.push(nonce.len() as u8);
    header.extend_from_slice(nonce);

    Ok(header)
}

/// Cabecera parseada de un sobre v0.5.
#[derive(Debug, Clone)]
pub struct ParsedHeader {
    pub algo: Algo,
    pub version: u8,
    pub aad: Vec<u8>,
    pub nonce: Vec<u8>,

    /// Offset donde comienza el ciphertext.
    pub ct_offset: usize,

    /// Cabecera utilizada como AAD del AEAD.
    pub authenticated: Vec<u8>,
}

/// Detecta el magic y la version del sobre v0.5.
pub fn is_v05(data: &[u8]) -> bool {
    data.len() >= 5 && data[..4] == MAGIC && data[4] == VERSION
}

/// Parsea y valida la cabecera de un sobre v0.5.
pub fn parse_header(data: &[u8]) -> Result<ParsedHeader, String> {
    if data.len() < HEADER_FIXED_LEN {
        return Err("Sobre v0.5 demasiado corto para la cabecera.".to_string());
    }

    if data[..4] != MAGIC {
        return Err("Magic de sobre v0.5 invalido.".to_string());
    }

    let version = data[4];

    if version != VERSION {
        return Err(format!(
            "Version de sobre no soportada: {version} \
             (se esperaba {VERSION})."
        ));
    }

    let algo = Algo::from_id(data[5])?;

    // Los campos reservados deben permanecer en cero.
    if data[6] != 0 || data[7] != 0 {
        return Err("Flags o campos reservados no soportados.".to_string());
    }

    let mut aad_len_bytes = [0u8; 4];
    aad_len_bytes.copy_from_slice(&data[8..12]);

    let aad_len = u32::from_be_bytes(aad_len_bytes) as usize;

    if aad_len > MAX_AAD_LEN {
        return Err("AAD demasiado grande.".to_string());
    }

    let aad_start = HEADER_FIXED_LEN;

    let aad_end = aad_start
        .checked_add(aad_len)
        .ok_or_else(|| "Longitud de AAD desborda.".to_string())?;

    let nonce_len_position = aad_end;

    let nonce_start = nonce_len_position
        .checked_add(1)
        .ok_or_else(|| "Longitud de cabecera desborda.".to_string())?;

    if data.len() < nonce_start {
        return Err("Sobre v0.5 truncado en el AAD \
             o en la longitud del nonce."
            .to_string());
    }

    let aad = data[aad_start..aad_end].to_vec();

    let nonce_len = data[nonce_len_position] as usize;

    if nonce_len > MAX_NONCE_LEN {
        return Err("Longitud de nonce invalida.".to_string());
    }

    let nonce_end = nonce_start
        .checked_add(nonce_len)
        .ok_or_else(|| "Longitud de nonce desborda.".to_string())?;

    if data.len() < nonce_end {
        return Err("Sobre v0.5 truncado en el nonce.".to_string());
    }

    let nonce = data[nonce_start..nonce_end].to_vec();

    let authenticated = data[..nonce_end].to_vec();

    Ok(ParsedHeader {
        algo,
        version,
        aad,
        nonce,
        ct_offset: nonce_end,
        authenticated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_header() {
        let aad = b"filename.txt";
        let nonce = [7u8; 12];

        let header = build_header(Algo::AesGcm, &nonce, aad).unwrap();

        let parsed = parse_header(&header).unwrap();

        assert_eq!(parsed.algo, Algo::AesGcm);
        assert_eq!(parsed.version, VERSION);
        assert_eq!(parsed.aad, aad);
        assert_eq!(parsed.nonce, nonce);
        assert_eq!(parsed.ct_offset, header.len());
        assert_eq!(parsed.authenticated, header);
        assert!(is_v05(&header));
    }

    #[test]
    fn rejects_bad_magic() {
        let mut header = build_header(Algo::ChaCha20Poly1305, &[0u8; 12], b"").unwrap();

        header[0] = b'X';

        assert!(parse_header(&header).is_err());
    }

    #[test]
    fn rejects_reserved_fields() {
        let header = build_header(Algo::AesGcm, &[0u8; 12], b"metadata").unwrap();

        for index in [6, 7] {
            let mut modified = header.clone();
            modified[index] = 1;

            assert!(
                parse_header(&modified).is_err(),
                "Debe rechazar el campo reservado {index}"
            );
        }
    }

    #[test]
    fn rejects_oversized_aad() {
        let mut header = build_header(Algo::AesGcm, &[0u8; 12], b"").unwrap();

        header[8..12].copy_from_slice(&((MAX_AAD_LEN as u32) + 1).to_be_bytes());

        assert!(parse_header(&header).is_err());
    }

    #[test]
    fn rejects_oversized_nonce() {
        let mut header = build_header(Algo::AesGcm, &[0u8; 12], b"").unwrap();

        // Sin AAD, el byte 12 es nonce_len.
        header[HEADER_FIXED_LEN] = 33;
        header.extend_from_slice(&[0u8; 21]);

        assert!(parse_header(&header).is_err());
    }

    #[test]
    fn rejects_truncated_header() {
        let header = build_header(Algo::AesGcm, &[0u8; 12], b"metadata").unwrap();

        for length in 0..header.len() {
            assert!(
                parse_header(&header[..length]).is_err(),
                "Debe rechazar truncamiento en {length}"
            );
        }
    }

    #[test]
    fn rejects_unknown_algorithm() {
        let mut header = build_header(Algo::AesGcm, &[0u8; 12], b"").unwrap();

        header[5] = 255;

        assert!(parse_header(&header).is_err());
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut header = build_header(Algo::AesGcm, &[0u8; 12], b"").unwrap();

        header[4] = VERSION + 1;

        assert!(parse_header(&header).is_err());
    }

    #[test]
    fn builder_rejects_oversized_inputs() {
        let large_aad = vec![0u8; MAX_AAD_LEN + 1];
        let large_nonce = vec![0u8; MAX_NONCE_LEN + 1];

        assert!(build_header(Algo::AesGcm, &[0u8; 12], &large_aad).is_err());

        assert!(build_header(Algo::AesGcm, &large_nonce, b"").is_err());
    }

    #[test]
    fn accepts_maximum_allowed_lengths() {
        let aad = vec![0u8; MAX_AAD_LEN];
        let nonce = vec![0u8; MAX_NONCE_LEN];

        let header = build_header(Algo::AesGcm, &nonce, &aad).unwrap();

        let parsed = parse_header(&header).unwrap();

        assert_eq!(parsed.aad.len(), MAX_AAD_LEN);
        assert_eq!(parsed.nonce.len(), MAX_NONCE_LEN);
        assert_eq!(parsed.ct_offset, header.len());
    }
}
