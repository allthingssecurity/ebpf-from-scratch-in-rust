// The smallest pcap reader that works for files tcpdump writes on x86:
// a 24-byte file header, then a 16-byte header before every packet.
// Format: https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-04.html

pub struct Packet {
    pub data: Vec<u8>, // what was captured (at most the snap length)
    pub orig_len: u32, // how long the packet really was
}

/// Returns the link type (1 = Ethernet) and the packets.
pub fn read(bytes: &[u8]) -> Result<(u32, Vec<Packet>), String> {
    let u32_at = |i: usize| -> Result<u32, String> {
        let b = bytes.get(i..i + 4).ok_or("truncated file")?;
        Ok(u32::from_le_bytes(b.try_into().unwrap()))
    };
    // a1b2c3d4: microsecond timestamps; a1b23c4d: nanoseconds. Little-endian
    // files only, since we write and read them on the same machine.
    let magic = u32_at(0)?;
    if magic != 0xa1b2_c3d4 && magic != 0xa1b2_3c4d {
        return Err(format!("not a little-endian pcap file: {magic:#x}"));
    }
    let linktype = u32_at(20)?;
    let mut packets = Vec::new();
    let mut at = 24;
    while at < bytes.len() {
        let (caplen, orig_len) = (u32_at(at + 8)? as usize, u32_at(at + 12)?);
        let data = bytes.get(at + 16..at + 16 + caplen).ok_or("truncated")?;
        packets.push(Packet { data: data.to_vec(), orig_len });
        at += 16 + caplen;
    }
    Ok((linktype, packets))
}
