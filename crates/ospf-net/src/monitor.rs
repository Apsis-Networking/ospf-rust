//! Coalesce Linux link and address notifications into rediscovery requests.
use futures_util::StreamExt;
use rtnetlink::{Handle, MulticastGroup, new_multicast_connection};
use tokio::sync::mpsc;

/// Subscribe before the first interface dump, retaining one pending change during bursts.
///
/// # Errors
/// Returns the kernel error if netlink setup or multicast subscription fails.
pub fn watch_interfaces() -> std::io::Result<(Handle, mpsc::Receiver<()>)> {
    let (connection, handle, mut events) = new_multicast_connection(&[
        MulticastGroup::Link,
        MulticastGroup::Ipv4Ifaddr,
        MulticastGroup::Ipv6Ifaddr,
    ])?;
    let (notify, rx) = mpsc::channel(1);
    tokio::spawn(connection);
    tokio::spawn(async move {
        while let Some((_, sender)) = events.next().await {
            if sender.port_number() == 0
                && matches!(
                    notify.try_send(()),
                    Err(mpsc::error::TrySendError::Closed(()))
                )
            {
                break;
            }
        }
    });
    Ok((handle, rx))
}

#[tokio::test]
async fn subscriptions_allow_interface_dump() -> Result<(), Box<dyn std::error::Error>> {
    let (handle, _events) = watch_interfaces()?;
    assert!(
        crate::discover_interfaces(&handle)
            .await?
            .iter()
            .any(|i| i.name == "lo")
    );
    Ok(())
}
