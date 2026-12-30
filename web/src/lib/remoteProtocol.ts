export const PACKET_TAG_TILE_FRAME = 0x01;
export const PACKET_TAG_INPUT_EVENT = 0x02;
export const MAX_PACKET_SIZE = 8 * 1024 * 1024;
export const MAX_TILE_COUNT = 4096;
export const MAX_TILE_DATA_SIZE = 2 * 1024 * 1024;

const TILE_FRAME_HEADER_LEN = 17;
const TILE_ENTRY_HEADER_LEN = 12;

export const TileEncoding = {
  Jpeg: 1,
  Webp: 2,
} as const;
export type TileEncoding = (typeof TileEncoding)[keyof typeof TileEncoding];

export const MouseButtonKind = {
  Left: 1,
  Right: 2,
  Middle: 3,
  X1: 4,
  X2: 5,
} as const;
export type MouseButtonKind =
  (typeof MouseButtonKind)[keyof typeof MouseButtonKind];

export const SpecialKeyCode = {
  CtrlAltDel: 1,
  Win: 2,
  AltTab: 3,
  TaskManager: 4,
  LockScreen: 5,
} as const;
export type SpecialKeyCode =
  (typeof SpecialKeyCode)[keyof typeof SpecialKeyCode];

export type SpecialKeyName =
  | "ctrl_alt_del"
  | "win"
  | "alt_tab"
  | "task_manager"
  | "lock_screen";

export type RemoteMode = "live_view" | "remote_control";
export type QualityPreset = "auto" | "high_text" | "low_bandwidth";

export interface MonitorInfo {
  id: number;
  left: number;
  top: number;
  width: number;
  height: number;
}

export interface DirtyTile {
  x: number;
  y: number;
  w: number;
  h: number;
  data: Uint8Array<ArrayBuffer>;
}

export interface TileFrame {
  seq: bigint;
  monitor_id: number;
  screen_w: number;
  screen_h: number;
  encoding: TileEncoding;
  tiles: DirtyTile[];
}

export type RemoteInputEvent =
  | {
      type: "mouse_move";
      norm_x: number;
      norm_y: number;
      monitor_id: number;
    }
  | {
      type: "mouse_button";
      button: MouseButtonKind;
      pressed: boolean;
    }
  | {
      type: "mouse_wheel";
      delta_x: number;
      delta_y: number;
    }
  | {
      type: "key";
      scancode: number;
      extended: boolean;
      pressed: boolean;
    }
  | {
      type: "special_key";
      key: SpecialKeyCode;
    };

export type RemoteServerEvent =
  | {
      type: "session_ready";
      session_id: string;
      device_id: string;
      mode: RemoteMode;
      quality: QualityPreset;
      monitor_id: number;
    }
  | {
      type: "mode_changed";
      mode: RemoteMode;
    }
  | {
      type: "monitors";
      monitors: MonitorInfo[];
    }
  | {
      type: "capture_stopped";
      session_id?: string;
      reason?: string;
    }
  | {
      type: "session_ended";
      reason?: string;
    }
  | {
      type: "error";
      code?: string;
      message?: string;
    };

export function encodeTileFrame(frame: TileFrame): Uint8Array {
  if (frame.tiles.length > MAX_TILE_COUNT) {
    throw new Error(`Too many tiles: ${frame.tiles.length}`);
  }

  let totalSize = TILE_FRAME_HEADER_LEN;
  for (const tile of frame.tiles) {
    if (tile.data.byteLength > MAX_TILE_DATA_SIZE) {
      throw new Error(`Oversized tile: ${tile.data.byteLength}`);
    }
    totalSize += TILE_ENTRY_HEADER_LEN + tile.data.byteLength;
    if (totalSize > MAX_PACKET_SIZE) {
      throw new Error(`Oversized packet: ${totalSize}`);
    }
  }

  const out = new Uint8Array(totalSize);
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  let pos = 0;

  view.setUint8(pos++, PACKET_TAG_TILE_FRAME);
  view.setBigUint64(pos, frame.seq, true);
  pos += 8;
  view.setUint8(pos++, frame.monitor_id);
  view.setUint16(pos, frame.screen_w, true);
  pos += 2;
  view.setUint16(pos, frame.screen_h, true);
  pos += 2;
  view.setUint8(pos++, frame.encoding);
  view.setUint16(pos, frame.tiles.length, true);
  pos += 2;

  for (const tile of frame.tiles) {
    view.setUint16(pos, tile.x, true);
    pos += 2;
    view.setUint16(pos, tile.y, true);
    pos += 2;
    view.setUint16(pos, tile.w, true);
    pos += 2;
    view.setUint16(pos, tile.h, true);
    pos += 2;
    view.setUint32(pos, tile.data.byteLength, true);
    pos += 4;
    out.set(tile.data, pos);
    pos += tile.data.byteLength;
  }

  return out;
}

export function decodeTileFrame(bytes: Uint8Array): TileFrame {
  if (bytes.byteLength > MAX_PACKET_SIZE) {
    throw new Error(`Oversized packet: ${bytes.byteLength}`);
  }
  if (bytes.byteLength < 1) {
    throw new Error("Truncated tile frame packet");
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = 0;
  const need = (count: number) => {
    if (pos + count > bytes.byteLength) {
      throw new Error("Truncated tile frame packet");
    }
  };

  const tag = view.getUint8(pos++);
  if (tag !== PACKET_TAG_TILE_FRAME) {
    throw new Error(`Invalid packet tag: ${tag}`);
  }

  need(TILE_FRAME_HEADER_LEN - 1);
  const seq = view.getBigUint64(pos, true);
  pos += 8;
  const monitor_id = view.getUint8(pos++);
  const screen_w = view.getUint16(pos, true);
  pos += 2;
  const screen_h = view.getUint16(pos, true);
  pos += 2;
  const encodingRaw = view.getUint8(pos++);
  if (encodingRaw !== TileEncoding.Jpeg && encodingRaw !== TileEncoding.Webp) {
    throw new Error(`Invalid tile encoding: ${encodingRaw}`);
  }
  const tileCount = view.getUint16(pos, true);
  pos += 2;

  if (tileCount > MAX_TILE_COUNT) {
    throw new Error(`Too many tiles: ${tileCount}`);
  }
  if (tileCount * TILE_ENTRY_HEADER_LEN > bytes.byteLength - pos) {
    throw new Error("Truncated tile frame entries");
  }

  const tiles: DirtyTile[] = [];
  for (let i = 0; i < tileCount; i++) {
    need(TILE_ENTRY_HEADER_LEN);
    const x = view.getUint16(pos, true);
    pos += 2;
    const y = view.getUint16(pos, true);
    pos += 2;
    const w = view.getUint16(pos, true);
    pos += 2;
    const h = view.getUint16(pos, true);
    pos += 2;
    const dataLen = view.getUint32(pos, true);
    pos += 4;
    if (dataLen > MAX_TILE_DATA_SIZE) {
      throw new Error(`Oversized tile payload: ${dataLen}`);
    }
    need(dataLen);
    const data = bytes.slice(pos, pos + dataLen);
    pos += dataLen;
    tiles.push({ x, y, w, h, data });
  }

  if (pos !== bytes.byteLength) {
    throw new Error(`Trailing bytes in tile frame: ${bytes.byteLength - pos}`);
  }

  return {
    seq,
    monitor_id,
    screen_w,
    screen_h,
    encoding: encodingRaw,
    tiles,
  };
}

export function encodeInputEvent(event: RemoteInputEvent): Uint8Array {
  let out: Uint8Array;
  let view: DataView;

  switch (event.type) {
    case "mouse_move":
      out = new Uint8Array(7);
      view = new DataView(out.buffer);
      view.setUint8(0, PACKET_TAG_INPUT_EVENT);
      view.setUint8(1, 0x01);
      view.setUint16(2, event.norm_x, true);
      view.setUint16(4, event.norm_y, true);
      view.setUint8(6, event.monitor_id);
      return out;
    case "mouse_button":
      out = new Uint8Array(4);
      out[0] = PACKET_TAG_INPUT_EVENT;
      out[1] = 0x02;
      out[2] = event.button;
      out[3] = event.pressed ? 1 : 0;
      return out;
    case "mouse_wheel":
      out = new Uint8Array(6);
      view = new DataView(out.buffer);
      view.setUint8(0, PACKET_TAG_INPUT_EVENT);
      view.setUint8(1, 0x03);
      view.setInt16(2, event.delta_x, true);
      view.setInt16(4, event.delta_y, true);
      return out;
    case "key":
      out = new Uint8Array(6);
      view = new DataView(out.buffer);
      view.setUint8(0, PACKET_TAG_INPUT_EVENT);
      view.setUint8(1, 0x04);
      view.setUint16(2, event.scancode, true);
      view.setUint8(4, event.extended ? 1 : 0);
      view.setUint8(5, event.pressed ? 1 : 0);
      return out;
    case "special_key":
      out = new Uint8Array(3);
      out[0] = PACKET_TAG_INPUT_EVENT;
      out[1] = 0x05;
      out[2] = event.key;
      return out;
  }
}

export function decodeInputEvent(bytes: Uint8Array): RemoteInputEvent {
  if (bytes.byteLength > MAX_PACKET_SIZE) {
    throw new Error(`Oversized packet: ${bytes.byteLength}`);
  }
  if (bytes.byteLength < 2) {
    throw new Error("Truncated input event packet");
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = 0;
  const need = (count: number) => {
    if (pos + count > bytes.byteLength) {
      throw new Error("Truncated input event packet");
    }
  };
  const readBool = (): boolean => {
    need(1);
    const val = view.getUint8(pos++);
    if (val === 0) return false;
    if (val === 1) return true;
    throw new Error(`Invalid boolean flag: ${val}`);
  };

  const tag = view.getUint8(pos++);
  if (tag !== PACKET_TAG_INPUT_EVENT) {
    throw new Error(`Invalid packet tag: ${tag}`);
  }

  const kind = view.getUint8(pos++);
  let event: RemoteInputEvent;

  switch (kind) {
    case 0x01: {
      need(5);
      const norm_x = view.getUint16(pos, true);
      pos += 2;
      const norm_y = view.getUint16(pos, true);
      pos += 2;
      const monitor_id = view.getUint8(pos++);
      event = { type: "mouse_move", norm_x, norm_y, monitor_id };
      break;
    }
    case 0x02: {
      need(1);
      const btn = view.getUint8(pos++);
      if (btn < 1 || btn > 5) {
        throw new Error(`Invalid mouse button: ${btn}`);
      }
      const pressed = readBool();
      event = {
        type: "mouse_button",
        button: btn as MouseButtonKind,
        pressed,
      };
      break;
    }
    case 0x03: {
      need(4);
      const delta_x = view.getInt16(pos, true);
      pos += 2;
      const delta_y = view.getInt16(pos, true);
      pos += 2;
      event = { type: "mouse_wheel", delta_x, delta_y };
      break;
    }
    case 0x04: {
      need(2);
      const scancode = view.getUint16(pos, true);
      pos += 2;
      const extended = readBool();
      const pressed = readBool();
      event = { type: "key", scancode, extended, pressed };
      break;
    }
    case 0x05: {
      need(1);
      const key = view.getUint8(pos++);
      if (key < 1 || key > 5) {
        throw new Error(`Invalid special key: ${key}`);
      }
      event = { type: "special_key", key: key as SpecialKeyCode };
      break;
    }
    default:
      throw new Error(`Invalid input event kind: ${kind}`);
  }

  if (pos !== bytes.byteLength) {
    throw new Error(`Trailing bytes in input event: ${bytes.byteLength - pos}`);
  }

  return event;
}

export function normalizeCanvasCoords(
  clientX: number,
  clientY: number,
  rect: Pick<DOMRect, "left" | "top" | "width" | "height">
): { norm_x: number; norm_y: number } {
  if (rect.width <= 0 || rect.height <= 0) {
    return { norm_x: 0, norm_y: 0 };
  }
  const fx = Math.min(1, Math.max(0, (clientX - rect.left) / rect.width));
  const fy = Math.min(1, Math.max(0, (clientY - rect.top) / rect.height));
  return {
    norm_x: Math.round(fx * 65535),
    norm_y: Math.round(fy * 65535),
  };
}

export function buildRemoteWsUrl(
  deviceId: string,
  mode: "live" | "control"
): string {
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}/ws/admin/remote/${encodeURIComponent(
    deviceId
  )}?mode=${mode}`;
}

export function parseRemoteServerEvent(raw: string): RemoteServerEvent | null {
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed.type !== "string") return null;
    switch (parsed.type) {
      case "session_ready":
      case "mode_changed":
      case "monitors":
      case "capture_stopped":
      case "session_ended":
      case "error":
        return parsed as unknown as RemoteServerEvent;
      case "agent_error":
        return {
          type: "error",
          code: typeof parsed.code === "string" ? parsed.code : undefined,
          message:
            typeof parsed.message === "string" ? parsed.message : undefined,
        };
      default:
        return null;
    }
  } catch {
    return null;
  }
}
