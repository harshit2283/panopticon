//! Packet-shaped replay records built from two byte streams.

use panopticon_common::scope::{ROLE_CLIENT, STREAM_OFF_UNKNOWN};
use panopticon_common::{
    DataEvent, Direction, EventType, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
};

pub(super) type Endpoint = (u32, u16);
const TCP_FLAG_PSH: u8 = 0x08;

pub(super) fn packet(
    cookie: u64,
    from: Endpoint,
    to: Endpoint,
    client: bool,
    proto: u8,
    data: &[u8],
) -> DataEvent {
    // SAFETY: zero is valid for every DataEvent enum and clears the unused payload.
    let mut event: DataEvent = unsafe { std::mem::zeroed() };
    assert!(data.len() <= event.payload.len());
    event.event_type = EventType::TcPacket;
    event.direction = if client {
        Direction::Egress
    } else {
        Direction::Ingress
    };
    (
        event.src_addr,
        event.src_port,
        event.dst_addr,
        event.dst_port,
    ) = (from.0, from.1, to.0, to.1);
    event.socket_cookie = cookie;
    event.role = ROLE_CLIENT;
    event.stream_off = STREAM_OFF_UNKNOWN;
    event.ip_proto = proto;
    event.payload_len = data.len() as u32;
    event.orig_len = event.payload_len;
    event.payload[..data.len()].copy_from_slice(data);
    event
}

pub(super) struct TcpEvents {
    cookie: u64,
    endpoints: [Endpoint; 2],
    next_seq: [u32; 2],
    stream_off: [u64; 2],
}

impl TcpEvents {
    pub(super) fn new(cookie: u64, client: Endpoint, server: Endpoint) -> Self {
        Self {
            cookie,
            endpoints: [client, server],
            next_seq: [99, 899],
            stream_off: [0; 2],
        }
    }

    pub(super) fn handshake(&mut self) -> [DataEvent; 3] {
        [
            self.segment(true, TCP_FLAG_SYN, b""),
            self.segment(false, TCP_FLAG_SYN | TCP_FLAG_ACK, b""),
            self.ack(true),
        ]
    }

    pub(super) fn rejected_handshake(&mut self) -> [DataEvent; 2] {
        let syn = self.segment(true, TCP_FLAG_SYN, b"");
        let mut reset = self.reset(false);
        // A reset answering an initial SYN acknowledges it without a server sequence.
        reset.tcp_seq = 0;
        [syn, reset]
    }

    pub(super) fn data(&mut self, client: bool, data: &[u8]) -> DataEvent {
        self.segment(client, TCP_FLAG_PSH | TCP_FLAG_ACK, data)
    }

    pub(super) fn fin(&mut self, client: bool) -> DataEvent {
        self.segment(client, TCP_FLAG_FIN | TCP_FLAG_ACK, b"")
    }

    pub(super) fn reset(&mut self, client: bool) -> DataEvent {
        self.segment(client, TCP_FLAG_RST | TCP_FLAG_ACK, b"")
    }

    pub(super) fn ack(&mut self, client: bool) -> DataEvent {
        self.segment(client, TCP_FLAG_ACK, b"")
    }

    fn segment(&mut self, client: bool, flags: u8, data: &[u8]) -> DataEvent {
        let from = usize::from(!client);
        let to = usize::from(client);
        let mut event = packet(
            self.cookie,
            self.endpoints[from],
            self.endpoints[to],
            client,
            6,
            data,
        );
        event.tcp_flags = flags;
        event.tcp_seq = self.next_seq[from];
        if flags & TCP_FLAG_ACK != 0 {
            event.tcp_ack = self.next_seq[to];
        }
        if !data.is_empty() {
            event.stream_off = self.stream_off[from];
            self.stream_off[from] += data.len() as u64;
        }
        let control_bytes = u32::from(flags & (TCP_FLAG_SYN | TCP_FLAG_FIN) != 0);
        self.next_seq[from] = self.next_seq[from].wrapping_add(event.payload_len + control_bytes);
        event
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replay::{CaptureReader, CaptureWriter};
    use panopticon_common::MAX_PAYLOAD_SIZE;

    #[test]
    fn exchange_round_trips_with_per_direction_sequences() {
        let client = (0x7f00_0001, 51000);
        let server = (0x7f00_0001, 8080);
        let mut tcp = TcpEvents::new(7, client, server);
        let request = vec![b'x'; MAX_PAYLOAD_SIZE + 3];
        let response = b"ok";
        let mut writer = CaptureWriter::new(Vec::new(), 0).unwrap();
        for event in tcp.handshake() {
            writer.write_event(&event).unwrap();
        }
        for chunk in request.chunks(MAX_PAYLOAD_SIZE) {
            writer.write_event(&tcp.data(true, chunk)).unwrap();
        }
        writer.write_event(&tcp.fin(true)).unwrap();
        writer.write_event(&tcp.data(false, response)).unwrap();
        writer.write_event(&tcp.fin(false)).unwrap();
        writer.write_event(&tcp.ack(true)).unwrap();

        let bytes = writer.into_bytes().unwrap();
        let events = CaptureReader::new(bytes.as_slice())
            .unwrap()
            .read_all()
            .unwrap();
        assert_eq!(events.len(), 9);
        let expected = [
            (true, 99, 0, TCP_FLAG_SYN, STREAM_OFF_UNKNOWN, 0),
            (
                false,
                899,
                100,
                TCP_FLAG_SYN | TCP_FLAG_ACK,
                STREAM_OFF_UNKNOWN,
                0,
            ),
            (true, 100, 900, TCP_FLAG_ACK, STREAM_OFF_UNKNOWN, 0),
            (true, 100, 900, 0x18, 0, 4096),
            (true, 4196, 900, 0x18, 4096, 3),
            (
                true,
                4199,
                900,
                TCP_FLAG_FIN | TCP_FLAG_ACK,
                STREAM_OFF_UNKNOWN,
                0,
            ),
            (false, 900, 4200, 0x18, 0, 2),
            (
                false,
                902,
                4200,
                TCP_FLAG_FIN | TCP_FLAG_ACK,
                STREAM_OFF_UNKNOWN,
                0,
            ),
            (true, 4200, 903, TCP_FLAG_ACK, STREAM_OFF_UNKNOWN, 0),
        ];
        let (mut request_read, mut response_read) = (Vec::new(), Vec::new());
        for (event, (from_client, seq, ack, flags, offset, len)) in events.iter().zip(expected) {
            assert_eq!(event.socket_cookie, 7);
            assert_eq!(event.event_type, EventType::TcPacket);
            assert_eq!(event.ip_proto, 6);
            let (from, to, direction, reassembled) = if from_client {
                (client, server, Direction::Egress, &mut request_read)
            } else {
                (server, client, Direction::Ingress, &mut response_read)
            };
            assert_eq!((event.src_addr, event.src_port), from);
            assert_eq!((event.dst_addr, event.dst_port), to);
            assert_eq!(event.direction, direction);
            assert_eq!(
                (event.tcp_seq, event.tcp_ack, event.tcp_flags),
                (seq, ack, flags)
            );
            assert_eq!(
                (event.stream_off, event.payload_len, event.orig_len),
                (offset, len, len)
            );
            reassembled.extend_from_slice(&event.payload[..len as usize]);
        }
        assert_eq!(request_read, request);
        assert_eq!(response_read, response);
    }
}
