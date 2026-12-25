//! The node's `BGPAdvertisement` objects, patched through the Kubernetes API.
//! The one permission needed is `patch` on those names.

use std::time::Duration;

use kube::api::{Api, ApiResource, DynamicObject, GroupVersionKind, Patch, PatchParams};
use serde_json::{json, Value};
use tokio::sync::OnceCell;

use super::Advertisements;

/// The bound of one rank's writes, the client's making included.
const WRITE_BOUND: Duration = Duration::from_secs(2);

pub struct KubeAdvertisements {
    namespace: String,
    names: Vec<String>,
    client: OnceCell<kube::Client>,
}

impl KubeAdvertisements {
    /// The advertisements `names` of `namespace`, through the pod's own
    /// client, made at the first write.
    pub fn new(namespace: String, names: Vec<String>) -> Self {
        Self { namespace, names, client: OnceCell::new() }
    }

    /// [`new`](Self::new) through `client`.
    pub fn over(client: kube::Client, namespace: String, names: Vec<String>) -> Self {
        Self { namespace, names, client: OnceCell::new_with(Some(client)) }
    }

    async fn patch_all(&self, rank: u8) -> Result<(), String> {
        let connect = || async {
            let _ = rustls::crypto::ring::default_provider().install_default();
            kube::Client::try_default().await.map_err(|e| e.to_string())
        };
        let client = self.client.get_or_try_init(connect).await?;
        let kind = GroupVersionKind::gvk("metallb.io", "v1beta1", "BGPAdvertisement");
        let resource = ApiResource::from_gvk(&kind);
        let api: Api<DynamicObject> =
            Api::namespaced_with(client.clone(), &self.namespace, &resource);
        let wanted = if rank == 0 { Value::Null } else { json!(rank) };
        let patch = Patch::Merge(json!({ "spec": { "asPathPrepend": wanted } }));
        for name in &self.names {
            let object = api
                .patch(name, &PatchParams::default(), &patch)
                .await
                .map_err(|e| format!("{name}: {e}"))?;
            let held = object.data.pointer("/spec/asPathPrepend").cloned().unwrap_or(Value::Null);
            if held != wanted {
                return Err(format!(
                    "{name} holds asPathPrepend {held} after {wanted} was written: MetalLB 0.16.2 \
                     or later is needed"
                ));
            }
        }
        Ok(())
    }
}

impl Advertisements for KubeAdvertisements {
    async fn write(&self, rank: u8) -> Result<(), String> {
        tokio::time::timeout(WRITE_BOUND, self.patch_all(rank))
            .await
            .unwrap_or_else(|_| Err(format!("no answer within {} ms", WRITE_BOUND.as_millis())))
    }
}
