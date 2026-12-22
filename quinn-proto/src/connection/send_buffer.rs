use std::{
    collections::VecDeque,
    ops::{Deref, Range},
};

use bytes::{Buf, Bytes, BytesMut};

use crate::{VarInt, range_set::RangeSet};

/// Buffer of outgoing retransmittable stream data
#[derive(Default, Debug)]
pub(super) struct SendBuffer {
    /// Data queued by the application but not yet acknowledged. May or may not have been sent.
    unacked_segments: VecDeque<Segment>,
    /// Total size of `unacked_segments`
    unacked_len: usize,
    /// Acknowledged bytes removed from the first segment's view but still held by its allocation
    front_trimmed: usize,
    /// The first offset that hasn't been written by the application, i.e. the offset past the end of `unacked`
    offset: u64,
    /// The first offset that hasn't been sent
    ///
    /// Always lies in (offset - unacked.len())..offset
    unsent: u64,
    /// Acknowledged ranges which couldn't be discarded yet as they don't include the earliest
    /// offset in `unacked`
    // TODO: Recover storage from these by compacting (#700)
    acks: RangeSet,
    /// Previously transmitted ranges deemed lost
    retransmits: RangeSet,
    /// Segment `get` found last
    ///
    /// Data is mostly sent in order, so lookups start there rather than walk the whole buffer.
    /// `ack` keeps its offset at or above the first unacknowledged offset.
    cursor: Cursor,
}

impl SendBuffer {
    /// Construct an empty buffer at the initial offset
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Append application data to the end of the stream
    pub(super) fn write(&mut self, data: Bytes) {
        self.unacked_len += data.len();
        self.offset += data.len() as u64;
        self.unacked_segments.push_back(Segment::Shared(data));
    }

    /// Append a copy of application data to the end of the stream
    ///
    /// The copy goes onto the end of the last segment if that holds earlier copies and the two fit
    /// in `MAX_JOINED_LEN`, so small writes do not each retain a segment and an allocation.
    pub(super) fn write_slice(&mut self, data: &[u8]) {
        self.unacked_len += data.len();
        self.offset += data.len() as u64;

        let front = self.unacked_segments.len() == 1;
        if let Some(Segment::Owned(back)) = self.unacked_segments.back_mut()
            && back.len() + data.len() <= MAX_JOINED_LEN
        {
            if back.capacity() - back.len() < data.len() {
                let capacity = (2 * back.len()).clamp(back.len() + data.len(), MAX_JOINED_LEN);
                let mut joined = BytesMut::with_capacity(capacity);
                joined.extend_from_slice(back);
                **back = joined;
                if front {
                    // The acknowledged prefix was released with the old buffer
                    self.front_trimmed = 0;
                }
            }
            back.extend_from_slice(data);
        } else if data.len() >= MAX_JOINED_LEN {
            self.unacked_segments
                .push_back(Segment::Shared(Bytes::copy_from_slice(data)));
        } else {
            self.unacked_segments
                .push_back(Segment::Owned(Box::new(data.into())));
        }
    }

    /// Discard a range of acknowledged stream data
    pub(super) fn ack(&mut self, mut range: Range<u64>) {
        // Clamp the range to data which is still tracked
        let base_offset = self.offset - self.unacked_len as u64;
        range.start = base_offset.max(range.start);
        range.end = base_offset.max(range.end);

        if range.start == base_offset && self.acks.is_empty() {
            // Acknowledgements mostly arrive in order: skip the range set
            self.advance((range.end - range.start) as usize);
            return;
        }

        self.acks.insert(range);

        while self.acks.min() == Some(self.offset - self.unacked_len as u64) {
            let prefix = self.acks.pop_min().unwrap();
            self.advance((prefix.end - prefix.start) as usize);
        }
    }

    /// Compute the next range to transmit on this stream and update state to account for that
    /// transmission.
    ///
    /// `max_len` here includes the space which is available to transmit the
    /// offset and length of the data to send. The caller has to guarantee that
    /// there is at least enough space available to write maximum-sized metadata
    /// (8 byte offset + 8 byte length).
    ///
    /// The method returns a tuple:
    /// - The first return value indicates the range of data to send
    /// - The second return value indicates whether the length needs to be encoded
    ///   in the STREAM frames metadata (`true`), or whether it can be omitted
    ///   since the selected range will fill the whole packet.
    pub(super) fn poll_transmit(&mut self, mut max_len: usize) -> (Range<u64>, bool) {
        debug_assert!(max_len >= 8 + 8);
        let mut encode_length = false;

        if let Some(range) = self.retransmits.pop_min() {
            // Retransmit sent data

            // When the offset is known, we know how many bytes are required to encode it.
            // Offset 0 requires no space
            if range.start != 0 {
                max_len -= VarInt::size(unsafe { VarInt::from_u64_unchecked(range.start) });
            }
            if range.end - range.start < max_len as u64 {
                encode_length = true;
                max_len -= 8;
            }

            let end = range.end.min((max_len as u64).saturating_add(range.start));
            if end != range.end {
                self.retransmits.insert(end..range.end);
            }
            return (range.start..end, encode_length);
        }

        // Transmit new data

        // When the offset is known, we know how many bytes are required to encode it.
        // Offset 0 requires no space
        if self.unsent != 0 {
            max_len -= VarInt::size(unsafe { VarInt::from_u64_unchecked(self.unsent) });
        }
        if self.offset - self.unsent < max_len as u64 {
            encode_length = true;
            max_len -= 8;
        }

        let end = self
            .offset
            .min((max_len as u64).saturating_add(self.unsent));
        let result = self.unsent..end;
        self.unsent = end;
        (result, encode_length)
    }

    /// Returns data which is associated with a range
    ///
    /// This function can return a subset of the range, if the data is stored
    /// in noncontiguous fashion in the send buffer. In this case callers
    /// should call the function again with an incremented start offset to
    /// retrieve more data.
    pub(super) fn get(&mut self, offsets: Range<u64>) -> &[u8] {
        let base_offset = self.offset - self.unacked_len as u64;
        debug_assert!(
            offsets.start >= base_offset,
            "acknowledged data requested: {offsets:?}, base {base_offset}"
        );
        if offsets.start < base_offset {
            return &[];
        }

        // New data follows the segment found last; retransmits of earlier data walk from the front
        let mut cursor = match self.cursor {
            cursor if cursor.offset <= offsets.start => cursor,
            _ => Cursor {
                index: 0,
                offset: base_offset,
            },
        };
        while let Some(segment) = self.unacked_segments.get(cursor.index) {
            if offsets.start < cursor.offset + segment.len() as u64 {
                self.cursor = cursor;
                let segment = &self.unacked_segments[cursor.index];
                let start = (offsets.start - cursor.offset) as usize;
                let end = (offsets.end - cursor.offset) as usize;

                return &segment[start..end.min(segment.len())];
            }
            cursor.offset += segment.len() as u64;
            cursor.index += 1;
        }

        &[]
    }

    /// Drop `to_advance` bytes from the front of the unacknowledged data
    fn advance(&mut self, mut to_advance: usize) {
        self.unacked_len -= to_advance;
        while to_advance > 0 {
            let front = self
                .unacked_segments
                .front_mut()
                .expect("Expected buffered data");

            if front.len() <= to_advance {
                to_advance -= front.len();
                self.unacked_segments.pop_front();
                self.front_trimmed = 0;
                self.cursor.index = self.cursor.index.saturating_sub(1);

                if self.unacked_segments.len() * 4 < self.unacked_segments.capacity() {
                    self.unacked_segments.shrink_to_fit();
                }
            } else {
                front.advance(to_advance);
                self.front_trimmed += to_advance;
                to_advance = 0;
            }
        }
        if self.cursor.index == 0 {
            self.cursor.offset = self.offset - self.unacked_len as u64;
        }
    }

    /// Release abandoned data while preserving the final offset for RESET_STREAM
    pub(super) fn discard(&mut self) {
        *self = Self {
            offset: self.offset,
            unsent: self.offset,
            ..Self::default()
        };
    }

    /// Queue a range of sent but unacknowledged data to be retransmitted
    pub(super) fn retransmit(&mut self, range: Range<u64>) {
        debug_assert!(range.end <= self.unsent, "unsent data can't be lost");
        self.retransmits.insert(range);
    }

    pub(super) fn retransmit_all_for_0rtt(&mut self) {
        debug_assert_eq!(self.offset, self.unacked_len as u64);
        self.unsent = 0;
    }

    /// First stream offset unwritten by the application, i.e. the offset that the next write will
    /// begin at
    pub(super) fn offset(&self) -> u64 {
        self.offset
    }

    /// Whether all sent data has been acknowledged
    pub(super) fn is_fully_acked(&self) -> bool {
        self.unacked_len == 0
    }

    /// Whether there's data to send
    ///
    /// There may be sent unacknowledged data even when this is false.
    pub(super) fn has_unsent_data(&self) -> bool {
        self.unsent != self.offset || !self.retransmits.is_empty()
    }

    /// Bytes still retained from application writes, including acknowledged data
    pub(super) fn buffered(&self) -> u64 {
        (self.unacked_len + self.front_trimmed) as u64
    }
}

/// Position of a segment in `SendBuffer::unacked_segments`
#[derive(Default, Debug, Clone, Copy)]
struct Cursor {
    /// Index in `unacked_segments`
    index: usize,
    /// Stream offset of the segment's first byte
    offset: u64,
}

/// Contiguous data in `SendBuffer::unacked_segments`
#[derive(Debug)]
enum Segment {
    /// Copied writes, in a buffer of our own that later small copies can extend
    ///
    /// Boxed so that a segment takes no more room than `Bytes`.
    Owned(Box<BytesMut>),
    /// One write: the application's `Bytes`, or a copy too large to join
    Shared(Bytes),
}

impl Segment {
    fn advance(&mut self, cnt: usize) {
        match self {
            Self::Owned(data) => data.advance(cnt),
            Self::Shared(data) => data.advance(cnt),
        }
    }
}

impl Deref for Segment {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Owned(data) => data,
            Self::Shared(data) => data,
        }
    }
}

/// Largest segment that `SendBuffer::write_slice` builds by joining writes
///
/// A stream written only through `write_slice` retains at most
/// `2 * unacked_len / MAX_JOINED_LEN + 2` segments.
const MAX_JOINED_LEN: usize = 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_with_length() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        buf.write(MSG.into());
        // 0 byte offset => 19 bytes left => 13 byte data isn't enough
        // with 8 bytes reserved for length 11 payload bytes will fit
        assert_eq!(buf.poll_transmit(19), (0..11, true));
        assert_eq!(
            buf.poll_transmit(MSG.len() + 16 - 11),
            (11..MSG.len() as u64, true)
        );
        assert_eq!(
            buf.poll_transmit(58),
            (MSG.len() as u64..MSG.len() as u64, true)
        );
    }

    #[test]
    fn fragment_without_length() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with some extra data!";
        buf.write(MSG.into());
        // 0 byte offset => 19 bytes left => can be filled by 34 bytes payload
        assert_eq!(buf.poll_transmit(19), (0..19, false));
        assert_eq!(
            buf.poll_transmit(MSG.len() - 19 + 1),
            (19..MSG.len() as u64, false)
        );
        assert_eq!(
            buf.poll_transmit(58),
            (MSG.len() as u64..MSG.len() as u64, true)
        );
    }

    #[test]
    fn reserves_encoded_offset() {
        let mut buf = SendBuffer::new();

        // Pretend we have more than 1 GB of data in the buffer
        let chunk: Bytes = Bytes::from_static(&[0; 1024 * 1024]);
        for _ in 0..1025 {
            buf.write(chunk.clone());
        }

        const SIZE1: u64 = 64;
        const SIZE2: u64 = 16 * 1024;
        const SIZE3: u64 = 1024 * 1024 * 1024;

        // Offset 0 requires no space
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        buf.retransmit(0..16);
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        let mut transmitted = 16u64;

        // Offset 16 requires 1 byte
        assert_eq!(
            buf.poll_transmit((SIZE1 - transmitted + 1) as usize),
            (transmitted..SIZE1, false)
        );
        buf.retransmit(transmitted..SIZE1);
        assert_eq!(
            buf.poll_transmit((SIZE1 - transmitted + 1) as usize),
            (transmitted..SIZE1, false)
        );
        transmitted = SIZE1;

        // Offset 64 requires 2 bytes
        assert_eq!(
            buf.poll_transmit((SIZE2 - transmitted + 2) as usize),
            (transmitted..SIZE2, false)
        );
        buf.retransmit(transmitted..SIZE2);
        assert_eq!(
            buf.poll_transmit((SIZE2 - transmitted + 2) as usize),
            (transmitted..SIZE2, false)
        );
        transmitted = SIZE2;

        // Offset 16384 requires requires 4 bytes
        assert_eq!(
            buf.poll_transmit((SIZE3 - transmitted + 4) as usize),
            (transmitted..SIZE3, false)
        );
        buf.retransmit(transmitted..SIZE3);
        assert_eq!(
            buf.poll_transmit((SIZE3 - transmitted + 4) as usize),
            (transmitted..SIZE3, false)
        );
        transmitted = SIZE3;

        // Offset 1GB requires 8 bytes
        assert_eq!(
            buf.poll_transmit(chunk.len() + 8),
            (transmitted..transmitted + chunk.len() as u64, false)
        );
        buf.retransmit(transmitted..transmitted + chunk.len() as u64);
        assert_eq!(
            buf.poll_transmit(chunk.len() + 8),
            (transmitted..transmitted + chunk.len() as u64, false)
        );
    }

    #[test]
    fn multiple_segments() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        const MSG_LEN: u64 = MSG.len() as u64;

        const SEG1: &[u8] = b"He";
        buf.write(SEG1.into());
        const SEG2: &[u8] = b"llo,";
        buf.write(SEG2.into());
        const SEG3: &[u8] = b" w";
        buf.write(SEG3.into());
        const SEG4: &[u8] = b"o";
        buf.write(SEG4.into());
        const SEG5: &[u8] = b"rld!";
        buf.write(SEG5.into());

        assert_eq!(aggregate_unacked(&buf), MSG);

        assert_eq!(buf.poll_transmit(16), (0..8, true));
        assert_eq!(buf.get(0..5), SEG1);
        assert_eq!(buf.get(2..8), SEG2);
        assert_eq!(buf.get(6..8), SEG3);

        assert_eq!(buf.poll_transmit(16), (8..MSG_LEN, true));
        assert_eq!(buf.get(8..MSG_LEN), SEG4);
        assert_eq!(buf.get(9..MSG_LEN), SEG5);

        assert_eq!(buf.poll_transmit(42), (MSG_LEN..MSG_LEN, true));

        // Now drain the segments
        buf.ack(0..1);
        assert_eq!(aggregate_unacked(&buf), &MSG[1..]);
        buf.ack(0..3);
        assert_eq!(aggregate_unacked(&buf), &MSG[3..]);
        buf.ack(3..5);
        assert_eq!(aggregate_unacked(&buf), &MSG[5..]);
        buf.ack(7..9);
        assert_eq!(aggregate_unacked(&buf), &MSG[5..]);
        buf.ack(4..7);
        assert_eq!(aggregate_unacked(&buf), &MSG[9..]);
        buf.ack(0..MSG_LEN);
        assert_eq!(aggregate_unacked(&buf), &[] as &[u8]);
    }

    #[test]
    fn get_across_acks_and_retransmits() {
        let mut buf = SendBuffer::new();
        for segment in [&b"abc"[..], b"def", b"ghi", b"jkl"] {
            buf.write(segment.into());
        }
        assert_eq!(buf.poll_transmit(64), (0..12, true));

        assert_eq!(buf.get(7..12), b"hi");
        assert_eq!(buf.get(1..12), b"bc");
        assert_eq!(buf.get(10..12), b"kl");

        buf.ack(0..4);
        assert_eq!(buf.get(10..12), b"kl");
        assert_eq!(buf.get(4..12), b"ef");

        buf.ack(4..10);
        assert_eq!(buf.get(10..12), b"kl");
        buf.ack(10..11);
        assert_eq!(buf.get(11..12), b"l");
    }

    #[test]
    fn small_copies_are_joined() {
        let mut buf = SendBuffer::new();
        let lens = [1, 3, 16, 64, 256, MAX_JOINED_LEN - 1, MAX_JOINED_LEN + 1];
        let data: Vec<u8> = (0..40 * lens.iter().sum::<usize>())
            .map(|n| (n * 7 % 251) as u8)
            .collect();
        let mut written = 0;
        for len in lens.into_iter().cycle().take(40 * lens.len()) {
            buf.write_slice(&data[written..written + len]);
            written += len;
        }
        assert_eq!(aggregate_unacked(&buf), data);
        let segments = buf.unacked_segments.len();
        assert!(
            segments <= 2 * data.len() / MAX_JOINED_LEN + 2,
            "{segments} segments"
        );
        for segment in &buf.unacked_segments {
            match segment {
                Segment::Owned(joined) => assert!(joined.capacity() <= 2 * joined.len()),
                Segment::Shared(copy) => assert!(copy.len() >= MAX_JOINED_LEN),
            }
        }
        assert_eq!(buf.buffered(), data.len() as u64);
    }

    #[test]
    fn join_boundary() {
        let mut buf = SendBuffer::new();
        buf.write_slice(&[1; MAX_JOINED_LEN - 1]);
        buf.write_slice(&[2]);
        buf.write_slice(&[3; MAX_JOINED_LEN]);
        assert_eq!(buf.unacked_segments.len(), 2);
        assert!(matches!(buf.unacked_segments[0], Segment::Owned(_)));
        assert!(matches!(buf.unacked_segments[1], Segment::Shared(_)));
    }

    #[test]
    fn segment_is_no_larger_than_bytes() {
        assert_eq!(size_of::<Segment>(), size_of::<Bytes>());
    }

    #[test]
    fn join_onto_trimmed_front() {
        let mut buf = SendBuffer::new();
        for _ in 0..3 {
            buf.write_slice(b"ab");
        }
        assert_eq!(buf.poll_transmit(64), (0..6, true));
        buf.ack(0..4);
        assert_eq!(buf.buffered(), 6);

        // Extending in place keeps the acknowledged prefix allocated
        buf.write_slice(b"cd");
        assert_eq!(buf.buffered(), 8);
        // Copying into a larger buffer releases it
        buf.write_slice(b"ef");
        assert_eq!(buf.buffered(), 6);
        assert_eq!(buf.unacked_segments.len(), 1);
        assert_eq!(aggregate_unacked(&buf), b"abcdef");
    }

    #[test]
    fn join_after_send_ack_and_loss() {
        let mut buf = SendBuffer::new();
        let data: Vec<u8> = (0..64u8).collect();
        let read = |buf: &mut SendBuffer, range: Range<u64>| {
            let mut start = range.start;
            let mut out = Vec::new();
            while start < range.end {
                let piece = buf.get(start..range.end).to_vec();
                assert!(!piece.is_empty(), "nothing at {start}");
                start += piece.len() as u64;
                out.extend_from_slice(&piece);
            }
            out
        };
        for piece in data[..16].chunks(4) {
            buf.write_slice(piece);
        }
        assert_eq!(buf.poll_transmit(16 + 8), (0..16, true));
        // Part of the segment is lost, a later part acknowledged out of order
        buf.retransmit(4..8);
        buf.ack(8..12);
        for piece in data[16..32].chunks(4) {
            buf.write_slice(piece);
        }
        assert_eq!(buf.unacked_segments.len(), 1);
        assert_eq!(read(&mut buf, 0..32), &data[..32]);
        assert_eq!(buf.poll_transmit(64), (4..8, true));
        assert_eq!(buf.get(4..8), &data[4..8]);
        assert_eq!(buf.poll_transmit(64), (16..32, true));
        assert_eq!(buf.get(16..32), &data[16..32]);

        buf.ack(0..6);
        assert_eq!(buf.buffered(), 32);
        buf.write_slice(&data[32..64]);
        assert_eq!(buf.unacked_segments.len(), 1);
        assert_eq!(buf.buffered(), 58);
        assert_eq!(read(&mut buf, 6..64), &data[6..64]);
        assert_eq!(buf.poll_transmit(64), (32..64, true));

        buf.ack(6..8);
        buf.ack(12..40);
        assert_eq!(aggregate_unacked(&buf), &data[40..]);
        assert_eq!(read(&mut buf, 40..64), &data[40..]);
        assert_eq!(buf.buffered(), 58);
    }

    #[test]
    fn retransmit() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with extra data!";
        buf.write(MSG.into());
        // Transmit two frames
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (16..23, true));
        // Lose the first, but not the second
        buf.retransmit(0..16);
        // Ensure we only retransmit the lost frame, then continue sending fresh data
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (23..MSG.len() as u64, true));
        // Lose the second frame
        buf.retransmit(16..23);
        assert_eq!(buf.poll_transmit(16), (16..23, true));
    }

    #[test]
    fn ack() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        buf.write(MSG.into());
        assert_eq!(buf.poll_transmit(16), (0..8, true));
        buf.ack(0..8);
        assert_eq!(aggregate_unacked(&buf), &MSG[8..]);
    }

    #[test]
    fn reordered_ack() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with extra data!";
        buf.write(MSG.into());
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (16..23, true));
        buf.ack(16..23);
        assert_eq!(aggregate_unacked(&buf), MSG);
        buf.ack(0..16);
        assert_eq!(aggregate_unacked(&buf), &MSG[23..]);
        assert!(buf.acks.is_empty());
    }

    #[test]
    fn ack_in_and_out_of_order() {
        let mut buf = SendBuffer::new();
        let data: Vec<u8> = (0..20_000u32).map(|n| (n * 7 % 251) as u8).collect();
        let mut written = 0;
        let mut acked = 0;
        for round in 0..400usize {
            let len = 1 + round * 13 % 97;
            if written + len <= data.len() {
                buf.write(Bytes::copy_from_slice(&data[written..written + len]));
                written += len;
            }
            let read = |buf: &mut SendBuffer, range: Range<u64>| {
                let mut start = range.start;
                let mut out = Vec::new();
                while start < range.end {
                    let piece = buf.get(start..range.end).to_vec();
                    assert!(!piece.is_empty(), "round {round}: nothing at {start}");
                    start += piece.len() as u64;
                    out.extend_from_slice(&piece);
                }
                out
            };
            let ahead = (acked + round * 31 % 150).min(written);
            assert_eq!(
                read(&mut buf, acked as u64..ahead as u64),
                &data[acked..ahead],
                "round {round}: from the front"
            );
            let back = acked + (ahead - acked) / 3;
            assert_eq!(
                read(&mut buf, back as u64..ahead as u64),
                &data[back..ahead],
                "round {round}: behind the last lookup"
            );
            if round % 3 == 0 {
                let skip = (acked + 5).min(written);
                let end = (skip + 40).min(written);
                buf.ack(skip as u64..end as u64);
                buf.ack(acked as u64..skip as u64);
                acked = end;
            } else {
                let end = (acked + round % 50).min(written);
                buf.ack(acked as u64..end as u64);
                acked = end;
            }
            assert_eq!(
                aggregate_unacked(&buf),
                &data[acked..written],
                "round {round}"
            );
        }
    }

    fn aggregate_unacked(buf: &SendBuffer) -> Vec<u8> {
        let mut result = Vec::new();
        for segment in buf.unacked_segments.iter() {
            result.extend_from_slice(&segment[..]);
        }
        result
    }
}
