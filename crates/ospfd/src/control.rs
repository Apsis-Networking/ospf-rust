//! Bound concurrent client I/O and pass complete commands to the routing loop.
use super::{OspfEngine, Result, RpcRequest, RpcResponse, access::Control, mpsc, serve_connection};
use tokio::{sync::oneshot, task::JoinSet};
use tracing::error;
type Request = (RpcRequest, oneshot::Sender<RpcResponse>);

pub(super) fn listen(listener: Control) -> mpsc::Receiver<Request> {
    let (tx, rx) = mpsc::channel::<Request>(32);
    tokio::spawn(async move {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                ()=tx.closed()=>break,
                Some(_)=clients.join_next(),if !clients.is_empty()=>{},
                result=listener.accept(),if clients.len()<32=>{
                    let Ok(stream)=result else{tokio::time::sleep(std::time::Duration::from_millis(50)).await;continue;};
                    let tx=tx.clone();
                    clients.spawn(serve_connection(stream,move |req|async move{
                        let (reply,response)=oneshot::channel();
                        if tx.send((req,reply)).await.is_ok() && let Ok(resp)=response.await{return resp;}
                        RpcResponse::Error{message:"daemon shutting down".into()}
                    }));
                }
            }
        }
    });
    rx
}

pub(super) fn reload_response(result: Result<bool>) -> RpcResponse {
    match result {
        Ok(false) => RpcResponse::Error {
            message: "configuration loaded, kernel route updates pending".into(),
        },
        Ok(true) => RpcResponse::Ok {
            data: serde_json::json!({"reloaded":true}),
        },
        Err(err) => {
            error!(%err,"reload failed");
            RpcResponse::Error {
                message: "reload failed, previous configuration retained".into(),
            }
        }
    }
}

pub(super) fn query(
    req: &RpcRequest,
    engine: &OspfEngine,
    now: u64,
    installed: Vec<ospf_core::RouteEntry>,
) -> RpcResponse {
    let mut snap = engine.snapshot(now);
    snap.routes = installed;
    match req {
        RpcRequest::Health => RpcResponse::Ok {
            data: serde_json::json!({"status":"ok","router_id":snap.router_id,"neighbors":snap.neighbors.len(),"routes":snap.routes.len()}),
        },
        RpcRequest::Snapshot => to_rpc_ok(&snap),
        RpcRequest::Neighbors => to_rpc_ok(&snap.neighbors),
        RpcRequest::Lsdb => to_rpc_ok(&snap.lsdb),
        RpcRequest::Routes => to_rpc_ok(&snap.routes),
        RpcRequest::Reload => RpcResponse::Error {
            message: "reload requires routing loop".into(),
        },
    }
}
pub(super) fn to_rpc_ok<T: serde::Serialize>(val: &T) -> RpcResponse {
    match serde_json::to_value(val) {
        Ok(data) => RpcResponse::Ok { data },
        Err(err) => RpcResponse::Error {
            message: err.to_string(),
        },
    }
}

#[tokio::test]
async fn idle_client_does_not_block_health() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let p = dir.path().join("control");
    let mut requests = listen(super::prepare_socket_listener(&p)?);
    let _idle = tokio::net::UnixStream::connect(&p).await?;
    let client = tokio::spawn(async move { ospf_rpc::send_request(&p, &RpcRequest::Health).await });
    let (req, reply) = tokio::time::timeout(std::time::Duration::from_secs(2), requests.recv())
        .await?
        .ok_or_else(|| anyhow::anyhow!("closed"))?;
    let engine = OspfEngine::new(super::EngineConfig::default());
    assert!(reply.send(query(&req, &engine, 0, vec![])).is_ok());
    assert_eq!(client.await??["status"], "ok");
    assert!(matches!(
        reload_response(Err(anyhow::anyhow!("failed"))),
        RpcResponse::Error { .. }
    ));
    Ok(())
}
