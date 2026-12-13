use std::io;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const MAX_FRAME: usize = 256 * 1024;

// One connection pins a certificate through selection and signing, even across rotation.
#[derive(Serialize, Deserialize)]
pub struct Select {
    pub name: String,
    pub challenge: bool,
    pub schemes: Vec<u16>,
}

#[derive(Serialize, Deserialize)]
pub struct Selected {
    pub chain: Vec<Vec<u8>>,
    pub scheme: u16,
}

pub async fn send(socket: &mut UnixStream, value: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    socket.write_u32(bytes.len() as u32).await?;
    socket.write_all(&bytes).await
}

pub async fn recv<T: DeserializeOwned>(socket: &mut UnixStream) -> io::Result<T> {
    let len = socket.read_u32().await? as usize;
    if len > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; len];
    socket.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}
