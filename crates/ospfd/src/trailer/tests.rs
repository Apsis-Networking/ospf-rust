use super::*;
#[test]
fn rejects_replay_and_advances_epoch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config = TrailerConfig {
        sa_id: 1,
        lifetime: ospf_config::Lifetime::default(),
        additional_keys: Vec::new(),
        key: "example".into(),
        epoch_file: dir.path().join("epoch"),
    };
    let mut assoc = Association::open(&config)?;
    let src = "fe80::1".parse()?;
    let dst = "ff02::5".parse()?;
    let mut bytes = vec![3, 1, 0, 36];
    bytes.resize(36, 0);
    assert!(assoc.sign(&mut bytes, src));
    assert!(assoc.accept(&bytes, src, dst).is_some());
    assert!(assoc.accept(&bytes, src, dst).is_none());
    assert!(Association::open(&config)?.sequence > assoc.sequence);
    Ok(())
}

#[test]
fn rollover_overlap_and_expiry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let config: TrailerConfig = serde_json::from_value(serde_json::json!({
      "epoch_file":dir.path().join("epoch"),"sa_id":1,"key":"first",
      "lifetime":{"stop_generate":20,"stop_accept":25},
      "additional_keys":[{"sa_id":2,"key":"second","lifetime":{
        "start_accept":15,"start_generate":20,"stop_generate":40,"stop_accept":42}}]
    }))?;
    let mut assoc = Association::open(&config)?;
    let src = "fe80::1".parse()?;
    let dst = "ff02::5".parse()?;
    let mut packet = vec![3, 1, 0, 36];
    packet.resize(36, 0);
    let mut old = packet.clone();
    let mut new = packet.clone();
    assert!(assoc.sign_at(&mut old, src, 19));
    assert!(assoc.sign_at(&mut new, src, 20));
    assert!(!assoc.sign_at(&mut packet, src, 40));
    assert_eq!(packet.len(), 36);
    assert!(assoc.accept_at(&new, src, dst, 14).is_none());
    assert!(assoc.accept_at(&new, src, dst, 15).is_some());
    let mut receiver = Association::open(&config)?;
    assert!(receiver.accept_at(&old, src, dst, 25).is_none());
    assert!(receiver.accept_at(&old, src, dst, 24).is_some());
    assert!(receiver.accept_at(&new, src, dst, 24).is_some());
    assert!(receiver.accept_at(&new, src, dst, 24).is_none());
    Ok(())
}
