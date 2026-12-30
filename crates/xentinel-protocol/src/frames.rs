use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::messages::SpecialKey;

pub const PACKET_TAG_TILE_FRAME: u8 = 0x01;
pub const PACKET_TAG_INPUT_EVENT: u8 = 0x02;
pub const MAX_PACKET_SIZE: usize = 8 * 1024 * 1024;
pub const MAX_TILE_COUNT: usize = 4096;
pub const MAX_TILE_DATA_SIZE: usize = 2 * 1024 * 1024;

const TILE_FRAME_HEADER_LEN: usize = 17;
const TILE_ENTRY_HEADER_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("unexpected end of packet")]
    Truncated,
    #[error("invalid packet tag: {0:#04x}")]
    InvalidTag(u8),
    #[error("invalid encoding tag: {0:#04x}")]
    InvalidEncoding(u8),
    #[error("invalid input event kind: {0:#04x}")]
    InvalidInputKind(u8),
    #[error("invalid field value: {0}")]
    InvalidValue(&'static str),
    #[error("packet exceeds maximum allowed size ({0} bytes)")]
    OversizedPacket(usize),
    #[error("tile count {0} exceeds maximum ({MAX_TILE_COUNT})")]
    TooManyTiles(usize),
    #[error("tile payload size {0} exceeds maximum ({MAX_TILE_DATA_SIZE})")]
    OversizedTile(usize),
    #[error("trailing bytes in packet: {0}")]
    TrailingBytes(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum TileEncoding {
    Jpeg = 1,
    Webp = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyTile {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TileFrame {
    pub seq: u64,
    pub monitor_id: u8,
    pub screen_w: u16,
    pub screen_h: u16,
    pub encoding: TileEncoding,
    pub tiles: Vec<DirtyTile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MouseButtonKind {
    Left = 1,
    Right = 2,
    Middle = 3,
    X1 = 4,
    X2 = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteInputEvent {
    MouseMove {
        norm_x: u16,
        norm_y: u16,
        monitor_id: u8,
    },
    MouseButton {
        button: MouseButtonKind,
        pressed: bool,
    },
    MouseWheel {
        delta_x: i16,
        delta_y: i16,
    },
    Key {
        scancode: u16,
        extended: bool,
        pressed: bool,
    },
    SpecialKey(SpecialKey),
}

pub fn encode_tile_frame(frame: &TileFrame) -> Result<Vec<u8>, FrameError> {
    if frame.tiles.len() > MAX_TILE_COUNT {
        return Err(FrameError::TooManyTiles(frame.tiles.len()));
    }

    let mut total_size = TILE_FRAME_HEADER_LEN;
    for tile in &frame.tiles {
        if tile.data.len() > MAX_TILE_DATA_SIZE {
            return Err(FrameError::OversizedTile(tile.data.len()));
        }
        total_size = total_size
            .checked_add(TILE_ENTRY_HEADER_LEN)
            .and_then(|s| s.checked_add(tile.data.len()))
            .ok_or(FrameError::OversizedPacket(usize::MAX))?;
        if total_size > MAX_PACKET_SIZE {
            return Err(FrameError::OversizedPacket(total_size));
        }
    }

    let mut buf = Vec::with_capacity(total_size);
    buf.push(PACKET_TAG_TILE_FRAME);
    buf.extend_from_slice(&frame.seq.to_le_bytes());
    buf.push(frame.monitor_id);
    buf.extend_from_slice(&frame.screen_w.to_le_bytes());
    buf.extend_from_slice(&frame.screen_h.to_le_bytes());
    buf.push(frame.encoding as u8);
    buf.extend_from_slice(&(frame.tiles.len() as u16).to_le_bytes());

    for tile in &frame.tiles {
        buf.extend_from_slice(&tile.x.to_le_bytes());
        buf.extend_from_slice(&tile.y.to_le_bytes());
        buf.extend_from_slice(&tile.w.to_le_bytes());
        buf.extend_from_slice(&tile.h.to_le_bytes());
        buf.extend_from_slice(&(tile.data.len() as u32).to_le_bytes());
        buf.extend_from_slice(&tile.data);
    }

    Ok(buf)
}

pub fn decode_tile_frame(bytes: &[u8]) -> Result<TileFrame, FrameError> {
    if bytes.len() > MAX_PACKET_SIZE {
        return Err(FrameError::OversizedPacket(bytes.len()));
    }

    let mut r = Reader::new(bytes);
    let tag = r.read_u8()?;
    if tag != PACKET_TAG_TILE_FRAME {
        return Err(FrameError::InvalidTag(tag));
    }

    let seq = r.read_u64()?;
    let monitor_id = r.read_u8()?;
    let screen_w = r.read_u16()?;
    let screen_h = r.read_u16()?;
    let encoding = match r.read_u8()? {
        1 => TileEncoding::Jpeg,
        2 => TileEncoding::Webp,
        other => return Err(FrameError::InvalidEncoding(other)),
    };
    let tile_count = r.read_u16()? as usize;
    if tile_count > MAX_TILE_COUNT {
        return Err(FrameError::TooManyTiles(tile_count));
    }
    if tile_count * TILE_ENTRY_HEADER_LEN > r.remaining() {
        return Err(FrameError::Truncated);
    }

    let mut tiles = Vec::with_capacity(tile_count);
    for _ in 0..tile_count {
        let x = r.read_u16()?;
        let y = r.read_u16()?;
        let w = r.read_u16()?;
        let h = r.read_u16()?;
        let data_len = r.read_u32()? as usize;
        if data_len > MAX_TILE_DATA_SIZE {
            return Err(FrameError::OversizedTile(data_len));
        }
        let data = r.read_bytes(data_len)?.to_vec();
        tiles.push(DirtyTile { x, y, w, h, data });
    }

    r.finish()?;

    Ok(TileFrame {
        seq,
        monitor_id,
        screen_w,
        screen_h,
        encoding,
        tiles,
    })
}

pub fn encode_input_event(event: &RemoteInputEvent) -> Result<Vec<u8>, FrameError> {
    let mut buf = Vec::with_capacity(8);
    buf.push(PACKET_TAG_INPUT_EVENT);

    match *event {
        RemoteInputEvent::MouseMove {
            norm_x,
            norm_y,
            monitor_id,
        } => {
            buf.push(0x01);
            buf.extend_from_slice(&norm_x.to_le_bytes());
            buf.extend_from_slice(&norm_y.to_le_bytes());
            buf.push(monitor_id);
        }
        RemoteInputEvent::MouseButton { button, pressed } => {
            buf.push(0x02);
            buf.push(button as u8);
            buf.push(u8::from(pressed));
        }
        RemoteInputEvent::MouseWheel { delta_x, delta_y } => {
            buf.push(0x03);
            buf.extend_from_slice(&delta_x.to_le_bytes());
            buf.extend_from_slice(&delta_y.to_le_bytes());
        }
        RemoteInputEvent::Key {
            scancode,
            extended,
            pressed,
        } => {
            buf.push(0x04);
            buf.extend_from_slice(&scancode.to_le_bytes());
            buf.push(u8::from(extended));
            buf.push(u8::from(pressed));
        }
        RemoteInputEvent::SpecialKey(key) => {
            buf.push(0x05);
            buf.push(key as u8);
        }
    }

    Ok(buf)
}

pub fn decode_input_event(bytes: &[u8]) -> Result<RemoteInputEvent, FrameError> {
    if bytes.len() > MAX_PACKET_SIZE {
        return Err(FrameError::OversizedPacket(bytes.len()));
    }

    let mut r = Reader::new(bytes);
    let tag = r.read_u8()?;
    if tag != PACKET_TAG_INPUT_EVENT {
        return Err(FrameError::InvalidTag(tag));
    }

    let event = match r.read_u8()? {
        0x01 => RemoteInputEvent::MouseMove {
            norm_x: r.read_u16()?,
            norm_y: r.read_u16()?,
            monitor_id: r.read_u8()?,
        },
        0x02 => RemoteInputEvent::MouseButton {
            button: match r.read_u8()? {
                1 => MouseButtonKind::Left,
                2 => MouseButtonKind::Right,
                3 => MouseButtonKind::Middle,
                4 => MouseButtonKind::X1,
                5 => MouseButtonKind::X2,
                _ => return Err(FrameError::InvalidValue("mouse button")),
            },
            pressed: read_bool(&mut r)?,
        },
        0x03 => RemoteInputEvent::MouseWheel {
            delta_x: r.read_i16()?,
            delta_y: r.read_i16()?,
        },
        0x04 => RemoteInputEvent::Key {
            scancode: r.read_u16()?,
            extended: read_bool(&mut r)?,
            pressed: read_bool(&mut r)?,
        },
        0x05 => RemoteInputEvent::SpecialKey(match r.read_u8()? {
            1 => SpecialKey::CtrlAltDel,
            2 => SpecialKey::Win,
            3 => SpecialKey::AltTab,
            4 => SpecialKey::TaskManager,
            5 => SpecialKey::LockScreen,
            _ => return Err(FrameError::InvalidValue("special key")),
        }),
        other => return Err(FrameError::InvalidInputKind(other)),
    };

    r.finish()?;
    Ok(event)
}

fn read_bool(r: &mut Reader<'_>) -> Result<bool, FrameError> {
    match r.read_u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(FrameError::InvalidValue("boolean flag")),
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], FrameError> {
        let end = self.pos.checked_add(len).ok_or(FrameError::Truncated)?;
        if end > self.buf.len() {
            return Err(FrameError::Truncated);
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, FrameError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, FrameError> {
        let arr: [u8; 2] = self.read_bytes(2)?.try_into().expect("2 bytes");
        Ok(u16::from_le_bytes(arr))
    }

    fn read_i16(&mut self) -> Result<i16, FrameError> {
        let arr: [u8; 2] = self.read_bytes(2)?.try_into().expect("2 bytes");
        Ok(i16::from_le_bytes(arr))
    }

    fn read_u32(&mut self) -> Result<u32, FrameError> {
        let arr: [u8; 4] = self.read_bytes(4)?.try_into().expect("4 bytes");
        Ok(u32::from_le_bytes(arr))
    }

    fn read_u64(&mut self) -> Result<u64, FrameError> {
        let arr: [u8; 8] = self.read_bytes(8)?.try_into().expect("8 bytes");
        Ok(u64::from_le_bytes(arr))
    }

    fn finish(&self) -> Result<(), FrameError> {
        let rem = self.remaining();
        if rem != 0 {
            return Err(FrameError::TrailingBytes(rem));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_tile_frame_and_input_event_binary_roundtrip() {
        let frame = TileFrame {
            seq: 42,
            monitor_id: 0,
            screen_w: 1920,
            screen_h: 1080,
            encoding: TileEncoding::Jpeg,
            tiles: vec![
                DirtyTile {
                    x: 64,
                    y: 128,
                    w: 64,
                    h: 64,
                    data: vec![1, 2, 3, 4],
                },
                DirtyTile {
                    x: 256,
                    y: 512,
                    w: 64,
                    h: 64,
                    data: vec![9, 8, 7],
                },
            ],
        };
        let bytes = encode_tile_frame(&frame).unwrap();
        assert_eq!(bytes[0], PACKET_TAG_TILE_FRAME);
        let decoded = decode_tile_frame(&bytes).unwrap();
        assert_eq!(decoded, frame);

        let events = [
            RemoteInputEvent::MouseMove {
                norm_x: 32768,
                norm_y: 16384,
                monitor_id: 0,
            },
            RemoteInputEvent::MouseButton {
                button: MouseButtonKind::Left,
                pressed: true,
            },
            RemoteInputEvent::MouseWheel {
                delta_x: -120,
                delta_y: 240,
            },
            RemoteInputEvent::Key {
                scancode: 0x1C,
                extended: true,
                pressed: false,
            },
            RemoteInputEvent::SpecialKey(SpecialKey::CtrlAltDel),
        ];

        for ev in events {
            let ev_bytes = encode_input_event(&ev).unwrap();
            assert_eq!(ev_bytes[0], PACKET_TAG_INPUT_EVENT);
            assert_eq!(decode_input_event(&ev_bytes).unwrap(), ev);
        }
    }

    #[test]
    fn decode_rejects_malformed_truncated_and_oversized_frames() {
        assert!(matches!(decode_tile_frame(&[]), Err(FrameError::Truncated)));
        assert!(matches!(
            decode_tile_frame(&[0x99, 0, 0]),
            Err(FrameError::InvalidTag(0x99))
        ));

        let valid = encode_tile_frame(&TileFrame {
            seq: 1,
            monitor_id: 0,
            screen_w: 1920,
            screen_h: 1080,
            encoding: TileEncoding::Webp,
            tiles: vec![DirtyTile {
                x: 0,
                y: 0,
                w: 64,
                h: 64,
                data: vec![0xAA, 0xBB],
            }],
        })
        .unwrap();
        for len in 1..valid.len() {
            assert!(
                decode_tile_frame(&valid[..len]).is_err(),
                "expected error for truncated frame of len {len}"
            );
        }

        let mut with_trailing = valid.clone();
        with_trailing.push(0x00);
        assert!(matches!(
            decode_tile_frame(&with_trailing),
            Err(FrameError::TrailingBytes(1))
        ));

        let oversized = vec![PACKET_TAG_TILE_FRAME; MAX_PACKET_SIZE + 1];
        assert!(matches!(
            decode_tile_frame(&oversized),
            Err(FrameError::OversizedPacket(_))
        ));

        let mut bad_encoding = valid.clone();
        bad_encoding[14] = 0x7F;
        assert!(matches!(
            decode_tile_frame(&bad_encoding),
            Err(FrameError::InvalidEncoding(0x7F))
        ));

        let mut bad_count = valid[..17].to_vec();
        bad_count[15..17].copy_from_slice(&((MAX_TILE_COUNT as u16) + 1).to_le_bytes());
        assert!(matches!(
            decode_tile_frame(&bad_count),
            Err(FrameError::TooManyTiles(_))
        ));

        let mut oom_attempt = valid.clone();
        let data_len_offset = 17 + 8;
        oom_attempt[data_len_offset..data_len_offset + 4]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            decode_tile_frame(&oom_attempt),
            Err(FrameError::OversizedTile(_))
        ));

        assert!(matches!(decode_input_event(&[]), Err(FrameError::Truncated)));
        assert!(matches!(
            decode_input_event(&[PACKET_TAG_TILE_FRAME, 0x01]),
            Err(FrameError::InvalidTag(_))
        ));
        assert!(matches!(
            decode_input_event(&[PACKET_TAG_INPUT_EVENT, 0xFF]),
            Err(FrameError::InvalidInputKind(0xFF))
        ));
        assert!(matches!(
            decode_input_event(&[PACKET_TAG_INPUT_EVENT, 0x02, 0x01, 0x02]),
            Err(FrameError::InvalidValue("boolean flag"))
        ));
        assert!(matches!(
            decode_input_event(&[PACKET_TAG_INPUT_EVENT, 0x05, 0x01, 0x00]),
            Err(FrameError::TrailingBytes(1))
        ));
    }

    #[test]
    fn encode_rejects_oversized_tiles_or_packet() {
        let too_many = TileFrame {
            seq: 1,
            monitor_id: 0,
            screen_w: 1920,
            screen_h: 1080,
            encoding: TileEncoding::Jpeg,
            tiles: vec![
                DirtyTile {
                    x: 0,
                    y: 0,
                    w: 64,
                    h: 64,
                    data: vec![],
                };
                MAX_TILE_COUNT + 1
            ],
        };
        assert!(matches!(
            encode_tile_frame(&too_many),
            Err(FrameError::TooManyTiles(_))
        ));

        let oversized_tile = TileFrame {
            seq: 1,
            monitor_id: 0,
            screen_w: 1920,
            screen_h: 1080,
            encoding: TileEncoding::Jpeg,
            tiles: vec![DirtyTile {
                x: 0,
                y: 0,
                w: 64,
                h: 64,
                data: vec![0; MAX_TILE_DATA_SIZE + 1],
            }],
        };
        assert!(matches!(
            encode_tile_frame(&oversized_tile),
            Err(FrameError::OversizedTile(_))
        ));
    }
}
