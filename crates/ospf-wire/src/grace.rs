//! Link-local Grace-LSA TLVs shared by OSPFv2 and OSPFv3.
#[test]
fn grace_tlv_lengths_and_age() {
    let mut tlvs = vec![0, 1, 0, 4, 0, 0, 0, 30, 0, 2, 0, 1, 1, 0, 0, 0];
    assert_eq!(remaining(&tlvs, 10, None), Some(20));
    assert_eq!(remaining(&tlvs, 30, None), Some(0));
    for n in 0..16 {
        assert_eq!(remaining(&tlvs[..n], 0, None), None);
    }
    tlvs.extend([0, 3, 0, 4, 192, 0, 2, 1]);
    assert_eq!(planned(30, Some([192, 0, 2, 1])), tlvs);
    assert_eq!(remaining(&tlvs, 0, Some([192, 0, 2, 1])), Some(30));
    assert_eq!(remaining(&tlvs, 0, Some([192, 0, 2, 2])), None);
}

/// Parse mandatory grace period and restart reason, validating an optional required IPv4 source.
/// Returns zero for an expired or flushed advertisement.
#[must_use]
pub fn remaining(mut data: &[u8], age: u16, source: Option<[u8; 4]>) -> Option<u32> {
    let mut period = None;
    let mut reason = None;
    let mut address = None;
    while !data.is_empty() {
        let ([a, b, c, d], rest) = data.split_first_chunk::<4>()?;
        let size = usize::from(u16::from_be_bytes([*c, *d]));
        let value = rest.get(..size)?;
        data = rest.get(size.next_multiple_of(4)..)?;
        match u16::from_be_bytes([*a, *b]) {
            1 if period.is_none() => period = Some(u32::from_be_bytes(value.try_into().ok()?)),
            2 if reason.is_none() && size == 1 => reason = Some(value[0]),
            3 if address.is_none() => address = Some(<[u8; 4]>::try_from(value).ok()?),
            1..=3 => return None,
            _ => {}
        }
    }
    reason?;
    if source.is_some() && address != source {
        return None;
    }
    Some(
        period?
            .min(u32::from(crate::MAX_AGE))
            .saturating_sub(u32::from(age)),
    )
}

/// Encode the grace period, software restart reason and optional interface address.
#[must_use]
pub fn planned(period: u32, source: Option<[u8; 4]>) -> Vec<u8> {
    let mut data = vec![0, 1, 0, 4];
    data.extend(period.to_be_bytes());
    data.extend([0, 2, 0, 1, 1, 0, 0, 0]);
    if let Some(address) = source {
        data.extend([0, 3, 0, 4]);
        data.extend(address);
    }
    data
}
