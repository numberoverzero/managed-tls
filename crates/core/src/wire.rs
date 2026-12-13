use std::io::{self, ErrorKind::InvalidData, Read};

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::UnixStream;

// One socket keeps the same key through a handshake, even during renewal.
pub struct Select {
    pub name: String,
    pub challenge: bool,
    pub schemes: Vec<u16>,
}

impl Select {
    pub fn encode(
        name: &str,
        challenge: bool,
        schemes: impl ExactSizeIterator<Item = u16>,
    ) -> io::Result<Vec<u8>> {
        let mut request = Vec::with_capacity(4 + name.len() + 2 * schemes.len());
        request.push(challenge.into());
        request.push(name.len().try_into().map_err(|_| InvalidData)?);
        request.extend_from_slice(name.as_bytes());
        request.extend_from_slice(&length(schemes.len())?);
        for scheme in schemes {
            request.extend_from_slice(&scheme.to_be_bytes());
        }
        Ok(request)
    }

    pub async fn recv(socket: &mut UnixStream) -> io::Result<Self> {
        let mut input = BufReader::with_capacity(512, socket);
        let challenge = match input.read_u8().await? {
            0 => false,
            1 => true,
            _ => return Err(InvalidData.into()),
        };
        let mut bytes = vec![0; input.read_u8().await? as usize];
        input.read_exact(&mut bytes).await?;
        bytes.make_ascii_lowercase();
        let name = String::from_utf8(bytes).map_err(|_| InvalidData)?;
        let count = input.read_u16().await?;
        let mut schemes = Vec::with_capacity(count.into());
        for _ in 0..count {
            schemes.push(input.read_u16().await?);
        }
        Ok(Self {
            name,
            challenge,
            schemes,
        })
    }
}

const MAX_CERTS: u8 = 16;

pub fn validate_chain(chain: &[impl AsRef<[u8]>]) -> io::Result<()> {
    if chain.is_empty()
        || chain.len() > MAX_CERTS as usize
        || chain
            .iter()
            .any(|cert| cert.as_ref().len() > u16::MAX as usize)
    {
        return Err(InvalidData.into());
    }
    Ok(())
}

pub async fn send_chain(
    socket: &mut UnixStream,
    scheme: u16,
    chain: &[impl AsRef<[u8]>],
) -> io::Result<()> {
    validate_chain(chain)?;
    let mut out = BufWriter::with_capacity(4096, socket);
    out.write_u16(scheme).await?;
    out.write_u8(chain.len() as u8).await?;
    for cert in chain {
        let der = cert.as_ref();
        out.write_all(&length(der.len())?).await?;
        out.write_all(der).await?;
    }
    out.flush().await
}

pub fn recv_chain(input: &mut impl Read) -> io::Result<(u16, Vec<Vec<u8>>)> {
    let mut header = [0; 3];
    input.read_exact(&mut header)?;
    let [hi, lo, count @ 1..=MAX_CERTS] = header else {
        return Err(InvalidData.into());
    };
    let mut chain = Vec::with_capacity(count.into());
    for _ in 0..count {
        chain.push(recv(input)?);
    }
    Ok((u16::from_be_bytes([hi, lo]), chain))
}

fn length(n: usize) -> io::Result<[u8; 2]> {
    Ok(u16::try_from(n).map_err(|_| InvalidData)?.to_be_bytes())
}

pub fn frame(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(2 + data.len());
    bytes.extend_from_slice(&length(data.len())?);
    bytes.extend_from_slice(data);
    Ok(bytes)
}

pub fn recv(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0; 2];
    input.read_exact(&mut len)?;
    let mut bytes = vec![0; u16::from_be_bytes(len) as usize];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_empty_truncated_or_oversized_chains() {
        for mut data in [&[0, 1, 0][..], &[0, 1, 17], &[0, 1, 1, 0, 2, 1]] {
            assert!(recv_chain(&mut data).is_err());
        }
    }
}
