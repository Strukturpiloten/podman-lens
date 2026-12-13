//! Offline M2 acquisition coverage using bounded fixture transports.

#![allow(clippy::expect_used, clippy::panic)] // Test-only fixture access reports concise assertion failures.

use std::{collections::VecDeque, fs, path::PathBuf, sync::Mutex};

use podman_lens::{
    AcquisitionOptions, DiagnosticCode, LibpodHeader, LibpodHeaders, LibpodMethod, LibpodRequest, LibpodResponse,
    LibpodTransport, LibpodTransportFuture, ObservationField, ObservationOrigin, ProtectedEnvironmentEntry,
    ProtectedEnvironmentValue, ResourceDetails, ResourceKind, ResourceObservation, TransportError,
    UnmodelledCompleteness, acquire_inventory,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, Eq, PartialEq)]
enum ObservationState {
    Complete,
    Partial,
}
enum EnvironmentValue<'a> {
    Redacted,
    Included(&'a podman_lens::SensitiveEnvironmentValue),
}
trait EnvironmentEntryAccess {
    fn test_value(&self) -> EnvironmentValue<'_>;
}
impl EnvironmentEntryAccess for ProtectedEnvironmentEntry {
    fn test_value(&self) -> EnvironmentValue<'_> {
        match self.value() {
            ProtectedEnvironmentValue::AuthorizedOpaque(value) => EnvironmentValue::Included(value),
            _ => EnvironmentValue::Redacted,
        }
    }
}
#[derive(Clone)]
struct TestNetwork {
    internal: Option<bool>,
    options: Vec<String>,
    subnets: Vec<String>,
}
impl std::fmt::Debug for TestNetwork {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TestNetwork")
            .field("internal", &self.internal)
            .field("option_count", &self.options.len())
            .field("subnet_count", &self.subnets.len())
            .finish()
    }
}
impl TestNetwork {
    fn internal(&self) -> Option<bool> {
        self.internal
    }
    fn options(&self) -> &[String] {
        &self.options
    }
    fn subnets(&self) -> &[String] {
        &self.subnets
    }
}
trait ObservationTestAccess {
    fn identity(&self) -> &podman_lens::ResourceIdentity;
    fn state(&self) -> ObservationState;
    fn environment(&self) -> Vec<&ProtectedEnvironmentEntry>;
    fn image_aliases(&self) -> Vec<String>;
    fn network(&self) -> Option<TestNetwork>;
    fn memory_swappiness(&self) -> Option<u64>;
    fn secret_driver(&self) -> Option<&str>;
    fn unknown_fields(&self) -> &[podman_lens::UnmodelledField];
    fn unknown_fields_complete(&self) -> bool;
    fn findings(&self) -> &[podman_lens::InventoryFinding];
}
impl ObservationTestAccess for ResourceObservation {
    fn identity(&self) -> &podman_lens::ResourceIdentity {
        self.header().identity()
    }
    fn state(&self) -> ObservationState {
        if self.header().state() == podman_lens::ResourceObservationState::Complete {
            ObservationState::Complete
        } else {
            ObservationState::Partial
        }
    }
    fn environment(&self) -> Vec<&ProtectedEnvironmentEntry> {
        match self.details() {
            ResourceDetails::Container(value) => value.environment(),
            ResourceDetails::Image(value) => value.environment(),
            _ => return Vec::new(),
        }
        .observed()
        .map_or_default(|value| value.value().entries().iter().collect())
    }
    fn image_aliases(&self) -> Vec<String> {
        match self.details() {
            ResourceDetails::Image(value) => value
                .repo_tags()
                .observed()
                .map_or_default(|value| value.value().clone()),
            _ => Vec::new(),
        }
    }
    fn network(&self) -> Option<TestNetwork> {
        let ResourceDetails::Network(value) = self.details() else {
            return None;
        };
        Some(TestNetwork {
            internal: value.internal().observed().map(|value| *value.value()),
            options: value
                .options()
                .observed()
                .map_or_default(|value| value.value().keys().map(ToOwned::to_owned).collect()),
            subnets: value.subnets().observed().map_or_default(|value| {
                value
                    .value()
                    .iter()
                    .filter_map(|subnet| subnet.cidr().observed().map(|cidr| cidr.value().as_str().to_owned()))
                    .collect()
            }),
        })
    }
    fn memory_swappiness(&self) -> Option<u64> {
        let ResourceDetails::Container(value) = self.details() else {
            return None;
        };
        value.memory_swappiness().observed().map(|value| *value.value())
    }
    fn secret_driver(&self) -> Option<&str> {
        let ResourceDetails::Secret(value) = self.details() else {
            return None;
        };
        value
            .driver()
            .observed()
            .and_then(|value| value.value().name().observed())
            .map(|value| value.value().as_str())
    }
    fn unknown_fields(&self) -> &[podman_lens::UnmodelledField] {
        self.header().unmodelled_fields()
    }
    fn unknown_fields_complete(&self) -> bool {
        self.header().unmodelled_completeness() == UnmodelledCompleteness::Complete
    }
    fn findings(&self) -> &[podman_lens::InventoryFinding] {
        self.header().findings()
    }
}

fn container_memory_field(observation: &ResourceObservation) -> &ObservationField<u64> {
    let ResourceDetails::Container(container) = observation.details() else {
        panic!("fixture observation must be a container");
    };
    container.memory_swappiness()
}

fn volume_owner_fields(
    observation: &ResourceObservation,
) -> (
    &ObservationField<podman_lens::VolumeOwnerIdWireValue>,
    &ObservationField<podman_lens::VolumeOwnerIdWireValue>,
) {
    let ResourceDetails::Volume(volume) = observation.details() else {
        panic!("fixture observation must be a volume");
    };
    (volume.uid(), volume.gid())
}

#[derive(Deserialize)]
struct InventoryFixtureManifest {
    schema_version: u8,
    evidence_kind: String,
    sanitization: String,
    fixtures: Vec<InventoryFixture>,
}

#[derive(Deserialize)]
struct InventoryFixture {
    engine_version: String,
    api_version: String,
    release_tag: String,
    commit: String,
    source_url: String,
    artifact: String,
    sha256: String,
}

struct RecordingTransport {
    responses: Mutex<VecDeque<LibpodResponse>>,
    requests: Mutex<Vec<(LibpodMethod, String)>>,
}

impl RecordingTransport {
    fn new(responses: Vec<LibpodResponse>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<(LibpodMethod, String)> {
        self.requests.lock().expect("test lock").clone()
    }
}

impl LibpodTransport for RecordingTransport {
    fn send<'a>(&'a self, request: &'a LibpodRequest) -> LibpodTransportFuture<'a> {
        let response = self
            .requests
            .lock()
            .map_err(|_| TransportError::unavailable())
            .and_then(|mut requests| {
                requests.push((request.method(), request.path().as_str().to_owned()));
                self.responses
                    .lock()
                    .map_err(|_| TransportError::unavailable())
                    .and_then(|mut responses| responses.pop_front().ok_or_else(TransportError::unavailable))
            });
        Box::pin(async move { response })
    }
}

fn json(body: impl AsRef<[u8]>) -> Result<LibpodResponse, Box<dyn std::error::Error>> {
    Ok(LibpodResponse::new(
        200,
        LibpodHeaders::new(vec![LibpodHeader::new("content-type", "application/json")?]),
        body.as_ref().to_vec(),
    )?)
}

fn json_with_content_types(
    body: impl AsRef<[u8]>,
    content_types: &[&str],
) -> Result<LibpodResponse, Box<dyn std::error::Error>> {
    let headers = content_types
        .iter()
        .map(|value| LibpodHeader::new("Content-Type", *value))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(LibpodResponse::new(
        200,
        LibpodHeaders::new(headers),
        body.as_ref().to_vec(),
    )?)
}

fn oversized_json_string(private_sentinel: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(podman_lens::MAX_INVENTORY_JSON_BYTES + 1);
    body.push(b'"');
    body.extend_from_slice(private_sentinel.as_bytes());
    body.resize(podman_lens::MAX_INVENTORY_JSON_BYTES, b'x');
    body.push(b'"');
    assert_eq!(body.len(), podman_lens::MAX_INVENTORY_JSON_BYTES + 1);
    body
}

fn status(status: u16) -> Result<LibpodResponse, Box<dyn std::error::Error>> {
    Ok(LibpodResponse::new(status, LibpodHeaders::default(), Vec::new())?)
}

fn fixture_responses(version: &str) -> Result<Vec<LibpodResponse>, Box<dyn std::error::Error>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/inventory");
    let artifact = fs::read(root.join(format!("podman-{version}.responses.json")))?;
    let fixture: Value = serde_json::from_slice(&artifact)?;
    assert_eq!(fixture.get("engine_version").and_then(Value::as_str), Some(version));
    let responses = fixture
        .get("responses")
        .and_then(Value::as_array)
        .ok_or("fixture must provide ordered responses")?;
    responses
        .iter()
        .map(|response| {
            let status = response
                .get("status")
                .and_then(Value::as_u64)
                .ok_or("fixture response status must be an unsigned integer")?
                .try_into()?;
            let headers = response
                .get("headers")
                .and_then(Value::as_array)
                .ok_or("fixture response headers must be an array")?
                .iter()
                .map(|header| {
                    let pair = header.as_array().ok_or("fixture header must be a pair")?;
                    let [name, value] = pair.as_slice() else {
                        return Err("fixture header must contain exactly two values".into());
                    };
                    LibpodHeader::new(
                        name.as_str().ok_or("fixture header name must be a string")?,
                        value.as_str().ok_or("fixture header value must be a string")?,
                    )
                    .map_err(Into::into)
                })
                .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
            let body = response.get("body").cloned().unwrap_or(Value::Null);
            let body = if body.is_null() {
                Vec::new()
            } else {
                serde_json::to_vec(&body)?
            };
            Ok(LibpodResponse::new(status, LibpodHeaders::new(headers), body)?)
        })
        .collect()
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Exact ordered native request assertions are intentionally adjacent.
async fn acquisition_probes_lists_every_kind_then_inspects_canonical_stable_ids()
-> Result<(), Box<dyn std::error::Error>> {
    let transport = RecordingTransport::new(fixture_responses("6.1.0")?);
    let inventory = acquire_inventory(&transport, AcquisitionOptions::redacted()).await?;
    assert_eq!(inventory.sections().len(), 6);
    assert_eq!(inventory.service().api_version().original(), "6.1.0");
    let requests = transport.requests();
    assert!(requests.iter().all(|(method, _)| *method == LibpodMethod::Get));
    assert_eq!(
        requests,
        [
            "/libpod/_ping",
            "/v4.0.0/libpod/version",
            "/v6.1.0/libpod/containers/json?all=true&sync=true",
            "/v6.1.0/libpod/pods/json",
            "/v6.1.0/libpod/networks/json",
            "/v6.1.0/libpod/volumes/json",
            "/v6.1.0/libpod/images/json?all=true",
            "/v6.1.0/libpod/secrets/json",
            "/v6.1.0/libpod/containers/container-a/json",
            "/v6.1.0/libpod/containers/container-z/json",
            "/v6.1.0/libpod/pods/pod-1/json",
            "/v6.1.0/libpod/networks/network-1/json",
            "/v6.1.0/libpod/volumes/database-data/json",
            "/v6.1.0/libpod/images/sha256%3Aabc/json",
            "/v6.1.0/libpod/secrets/secret-1/json",
        ]
        .into_iter()
        .map(|path| (LibpodMethod::Get, path.to_owned()))
        .collect::<Vec<_>>()
    );
    assert!(
        requests
            .iter()
            .all(|(_, path)| !path.contains("showsecret") && !path.contains("/secrets/secret-1/data"))
    );

    let containers = inventory.section(ResourceKind::Container).expect("containers");
    assert_eq!(containers.observations()[0].identity().id(), "container-a");
    assert_eq!(containers.observations()[0].environment().len(), 2);
    assert!(
        containers.observations()[0]
            .environment()
            .iter()
            .all(|entry| matches!(entry.test_value(), EnvironmentValue::Redacted))
    );
    assert!(
        containers.observations()[0]
            .unknown_fields()
            .iter()
            .any(|field| field.path() == "$.FutureField")
    );
    assert!(
        containers.observations()[0]
            .unknown_fields()
            .iter()
            .any(|field| field.path() == "$.Config.FutureConfig")
    );
    assert_eq!(
        containers.observations()[0].unknown_fields()[0]
            .evidence()
            .api_version(),
        "6.1.0"
    );
    assert_eq!(containers.observations()[1].state(), ObservationState::Complete);
    let ResourceDetails::Container(second_container) = containers.observations()[1].details() else {
        return Err("second fixture observation must be a container".into());
    };
    assert!(matches!(second_container.labels(), ObservationField::Absent));
    assert!(
        containers.observations()[1].environment().is_empty(),
        "the second container must have no environment entries"
    );
    assert_eq!(containers.observations()[0].memory_swappiness(), Some(10));
    let ResourceDetails::Container(container) = containers.observations()[0].details() else {
        return Err("container fixture has the wrong detail kind".into());
    };
    let configured_image = container
        .configured_image()
        .observed()
        .ok_or("configured image must be observed")?;
    assert_eq!(configured_image.value(), "sha256:abc");
    assert_eq!(configured_image.origin(), ObservationOrigin::Configured);
    let local_image_id = container
        .local_image_id()
        .observed()
        .ok_or("local image ID must be observed")?;
    assert_eq!(local_image_id.value(), "sha256:abc");
    assert_eq!(local_image_id.origin(), ObservationOrigin::LocalResolution);
    assert!(
        !containers.observations()[0]
            .findings()
            .iter()
            .any(|finding| finding.code() == DiagnosticCode::RelationshipConflict)
    );
    assert!(!format!("{:?}", containers.observations()[0]).contains("fixture-label"));
    let network = inventory
        .section(ResourceKind::Network)
        .expect("network")
        .observations()[0]
        .network()
        .expect("network details");
    assert_eq!(network.internal(), Some(true));
    assert_eq!(network.options(), ["mtu"]);
    assert_eq!(network.subnets(), ["10.88.0.0/16"]);
    let secret = &inventory.section(ResourceKind::Secret).expect("secret").observations()[0];
    assert_eq!(secret.secret_driver(), Some("file"));
    assert!(
        !secret
            .unknown_fields()
            .iter()
            .any(|field| field.path() == "$.Spec.Driver")
    );
    assert!(
        secret
            .findings()
            .iter()
            .any(|finding| finding.code() == DiagnosticCode::SecretPayloadDiscarded)
    );
    let image = &inventory.section(ResourceKind::Image).expect("images").observations()[0];
    assert_eq!(
        image.image_aliases(),
        ["registry.example.invalid/team/image:1@sha256:abc", "image:latest"]
    );
    assert!(
        !format!(
            "{:?}",
            inventory
                .section(ResourceKind::Network)
                .expect("network")
                .observations()[0]
                .network()
        )
        .contains("fixture-option")
    );
    Ok(())
}

#[tokio::test]
async fn native_image_volume_and_secret_metadata_are_typed_and_redacted() -> Result<(), Box<dyn std::error::Error>> {
    let inventory = acquire_inventory(
        &RecordingTransport::new(fixture_responses("6.1.0")?),
        AcquisitionOptions::redacted(),
    )
    .await?;

    assert_native_volume_metadata(&inventory)?;
    assert_native_image_metadata(&inventory)?;
    assert_native_secret_metadata(&inventory)?;
    Ok(())
}

fn assert_native_volume_metadata(inventory: &podman_lens::ResourceInventory) -> Result<(), Box<dyn std::error::Error>> {
    let ResourceDetails::Volume(volume) = inventory
        .section(ResourceKind::Volume)
        .ok_or("volume section")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must contain volume details".into());
    };
    assert_eq!(
        volume
            .driver()
            .observed()
            .map(|value| (value.value().as_str(), value.origin())),
        Some(("local", ObservationOrigin::Effective))
    );
    assert_eq!(
        volume
            .created_at()
            .observed()
            .map(|value| (value.value().as_str(), value.origin())),
        Some(("2026-08-20T12:34:56.123456789+02:00", ObservationOrigin::Effective))
    );
    assert_eq!(
        volume
            .anonymous()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((false, ObservationOrigin::Effective))
    );
    Ok(())
}

fn assert_native_image_metadata(inventory: &podman_lens::ResourceInventory) -> Result<(), Box<dyn std::error::Error>> {
    let ResourceDetails::Image(image) = inventory
        .section(ResourceKind::Image)
        .ok_or("image section")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must contain image details".into());
    };
    assert_eq!(
        image.repo_tags().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::LocalResolution)
    );
    assert_eq!(
        image.repo_digests().observed().map(|value| value.value().clone()),
        Some(vec!["registry.example.invalid/team/image@sha256:abc".to_owned()])
    );
    assert_eq!(
        image
            .digest()
            .observed()
            .map(|value| (value.value().as_str(), value.origin())),
        Some(("sha256:abc", ObservationOrigin::Effective))
    );
    assert_eq!(
        image.created().observed().map(|value| value.value().as_str()),
        Some("2026-08-19T10:20:30Z")
    );
    assert_eq!(
        image
            .author()
            .observed()
            .map(|value| (value.value().as_str(), value.origin())),
        Some(("fixture author", ObservationOrigin::Configured))
    );
    assert_eq!(
        image.architecture().observed().map(|value| value.value().as_str()),
        Some("amd64")
    );
    assert_eq!(
        image.operating_system().observed().map(|value| value.value().as_str()),
        Some("linux")
    );
    assert_eq!(
        image.manifest_type().observed().map(|value| value.value().as_str()),
        Some("application/vnd.oci.image.manifest.v1+json")
    );
    Ok(())
}

fn assert_native_secret_metadata(inventory: &podman_lens::ResourceInventory) -> Result<(), Box<dyn std::error::Error>> {
    let secret_observation = &inventory
        .section(ResourceKind::Secret)
        .ok_or("secret section")?
        .observations()[0];
    let ResourceDetails::Secret(secret) = secret_observation.details() else {
        return Err("fixture must contain secret details".into());
    };
    let driver = secret.driver().observed().ok_or("secret driver")?;
    assert_eq!(driver.origin(), ObservationOrigin::Effective);
    assert_eq!(
        driver
            .value()
            .name()
            .observed()
            .map(|value| (value.value().as_str(), value.origin())),
        Some(("file", ObservationOrigin::Effective))
    );
    assert_eq!(
        driver
            .value()
            .options()
            .observed()
            .map(|value| (value.value().len(), value.origin())),
        Some((1, ObservationOrigin::Effective))
    );
    assert_eq!(
        secret.created_at().observed().map(|value| value.value().as_str()),
        Some("2026-08-18T09:08:07Z")
    );
    assert_eq!(
        secret.updated_at().observed().map(|value| value.value().as_str()),
        Some("2026-08-19T10:09:08+00:00")
    );
    let debug = format!("{secret_observation:?} {driver:?}");
    assert!(!debug.contains("SENTINEL_OPTION_NAME"));
    assert!(!debug.contains("SENTINEL_OPTION_VALUE"));
    assert!(!debug.contains("registry.example.invalid"));
    Ok(())
}

const B4_MALFORMED_CASES: &[(usize, ResourceKind, &str, &str)] = &[
    (
        12,
        ResourceKind::Volume,
        r#"{"Name":"database-data","Driver":false}"#,
        "$.Driver",
    ),
    (
        12,
        ResourceKind::Volume,
        r#"{"Name":"database-data","CreatedAt":"2025-02-29T00:00:00Z"}"#,
        "$.CreatedAt",
    ),
    (
        12,
        ResourceKind::Volume,
        r#"{"Name":"database-data","Anonymous":"false"}"#,
        "$.Anonymous",
    ),
    (
        13,
        ResourceKind::Image,
        r#"{"Id":"sha256:abc","RepoTags":[false]}"#,
        "$.RepoTags",
    ),
    (
        13,
        ResourceKind::Image,
        r#"{"Id":"sha256:abc","RepoDigests":[false]}"#,
        "$.RepoDigests",
    ),
    (
        13,
        ResourceKind::Image,
        r#"{"Id":"sha256:abc","Digest":false}"#,
        "$.Digest",
    ),
    (
        13,
        ResourceKind::Image,
        r#"{"Id":"sha256:abc","Created":"2026-01-01 00:00:00Z"}"#,
        "$.Created",
    ),
    (
        13,
        ResourceKind::Image,
        r#"{"Id":"sha256:abc","Author":false}"#,
        "$.Author",
    ),
    (
        13,
        ResourceKind::Image,
        r#"{"Id":"sha256:abc","Architecture":false}"#,
        "$.Architecture",
    ),
    (13, ResourceKind::Image, r#"{"Id":"sha256:abc","Os":false}"#, "$.Os"),
    (
        13,
        ResourceKind::Image,
        r#"{"Id":"sha256:abc","ManifestType":false}"#,
        "$.ManifestType",
    ),
    (
        14,
        ResourceKind::Secret,
        r#"{"ID":"secret-1","CreatedAt":"not-a-timestamp","Spec":{"Name":"db-password"}}"#,
        "$.CreatedAt",
    ),
    (
        14,
        ResourceKind::Secret,
        r#"{"ID":"secret-1","UpdatedAt":false,"Spec":{"Name":"db-password"}}"#,
        "$.UpdatedAt",
    ),
    (
        14,
        ResourceKind::Secret,
        r#"{"ID":"secret-1","Spec":{"Name":"db-password","Driver":{"Name":false}}}"#,
        "$.Spec.Driver.Name",
    ),
    (
        14,
        ResourceKind::Secret,
        r#"{"ID":"secret-1","Spec":{"Name":"db-password","Driver":{"Options":{"private":false}}}}"#,
        "$.Spec.Driver.Options",
    ),
];

#[tokio::test]
async fn native_image_volume_and_secret_metadata_malformed_fields_fail_closed() -> Result<(), Box<dyn std::error::Error>>
{
    for &(response_index, kind, body, expected_path) in B4_MALFORMED_CASES {
        let mut responses = fixture_responses("6.1.0")?;
        responses[response_index] = json(body)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory.section(kind).ok_or("resource section")?.observations()[0];
        let malformed = match (observation.details(), expected_path) {
            (ResourceDetails::Volume(value), "$.Driver") => value.driver().is_malformed(),
            (ResourceDetails::Volume(value), "$.CreatedAt") => value.created_at().is_malformed(),
            (ResourceDetails::Volume(value), "$.Anonymous") => value.anonymous().is_malformed(),
            (ResourceDetails::Image(value), "$.RepoTags") => value.repo_tags().is_malformed(),
            (ResourceDetails::Image(value), "$.RepoDigests") => value.repo_digests().is_malformed(),
            (ResourceDetails::Image(value), "$.Digest") => value.digest().is_malformed(),
            (ResourceDetails::Image(value), "$.Created") => value.created().is_malformed(),
            (ResourceDetails::Image(value), "$.Author") => value.author().is_malformed(),
            (ResourceDetails::Image(value), "$.Architecture") => value.architecture().is_malformed(),
            (ResourceDetails::Image(value), "$.Os") => value.operating_system().is_malformed(),
            (ResourceDetails::Image(value), "$.ManifestType") => value.manifest_type().is_malformed(),
            (ResourceDetails::Secret(value), "$.CreatedAt") => value.created_at().is_malformed(),
            (ResourceDetails::Secret(value), "$.UpdatedAt") => value.updated_at().is_malformed(),
            (ResourceDetails::Secret(value), "$.Spec.Driver.Name") => value
                .driver()
                .observed()
                .is_some_and(|driver| driver.value().name().is_malformed()),
            (ResourceDetails::Secret(value), "$.Spec.Driver.Options") => value
                .driver()
                .observed()
                .is_some_and(|driver| driver.value().options().is_malformed()),
            _ => false,
        };
        assert!(malformed, "{kind:?} {expected_path}");
        assert!(observation.findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some(expected_path)
        }));
    }
    Ok(())
}

#[tokio::test]
async fn native_network_ipam_and_routes_are_typed_effective_observations() -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[11] = json(
        r#"{
          "id":"network-1","name":"app",
          "subnets":[
            {"subnet":"192.0.2.0/24","gateway":"192.0.2.1","lease_range":{"start_ip":"192.0.2.10","end_ip":"192.0.2.20"}},
            {"subnet":"2001:db8:1::/64","gateway":"2001:db8:1::1","lease_range":{"start_ip":"2001:db8:1::10","end_ip":"2001:db8:1::20"}}
          ],
          "routes":[
            {"destination":"198.51.100.0/24","gateway":"192.0.2.1"},
            {"destination":"203.0.113.0/24","gateway":"192.0.2.1","metric":0,"route_type":"unicast"},
            {"destination":"2001:db8:2::/64","route_type":"blackhole"},
            {"destination":"2001:db8:3::/64","route_type":"unreachable"},
            {"destination":"2001:db8:4::/64","route_type":"prohibit"}
          ]
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Network(network) = inventory
        .section(ResourceKind::Network)
        .ok_or("network section must be present")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode as a network".into());
    };
    let subnets = network.subnets().observed().ok_or("subnets must be observed")?;
    assert_eq!(subnets.origin(), ObservationOrigin::Effective);
    assert_eq!(subnets.value().len(), 2);
    let ipv4 = &subnets.value()[0];
    assert_eq!(
        ipv4.cidr().observed().map(|value| value.value().as_str()),
        Some("192.0.2.0/24")
    );
    assert_eq!(
        ipv4.gateway().observed().map(|value| value.value().to_string()),
        Some("192.0.2.1".to_owned())
    );
    assert_eq!(
        ipv4.lease_range().observed().map(|value| {
            (
                value
                    .value()
                    .start_ip()
                    .observed()
                    .map(|start| start.value().to_string()),
                value.value().end_ip().observed().map(|end| end.value().to_string()),
            )
        }),
        Some((Some("192.0.2.10".to_owned()), Some("192.0.2.20".to_owned())))
    );
    assert_eq!(
        ipv4.cidr().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert_eq!(
        ipv4.gateway().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert_eq!(
        ipv4.lease_range().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert_eq!(
        subnets.value()[1].cidr().observed().map(|value| value.value().as_str()),
        Some("2001:db8:1::/64")
    );

    let routes = network.routes().observed().ok_or("routes must be observed")?;
    assert_eq!(routes.origin(), ObservationOrigin::Effective);
    assert_eq!(routes.value().len(), 5);
    assert_eq!(
        routes.value()[0].route_type().observed().map(|value| *value.value()),
        Some(podman_lens::NativeNetworkRouteType::Unicast)
    );
    assert_eq!(
        routes.value()[0]
            .route_type()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert!(matches!(routes.value()[0].metric(), ObservationField::Absent));
    assert_eq!(
        routes.value()[1].metric().observed().map(|value| *value.value()),
        Some(0)
    );
    assert_eq!(
        routes.value()[2].route_type().observed().map(|value| *value.value()),
        Some(podman_lens::NativeNetworkRouteType::Blackhole)
    );
    assert_eq!(
        routes.value()[3].route_type().observed().map(|value| *value.value()),
        Some(podman_lens::NativeNetworkRouteType::Unreachable)
    );
    assert_eq!(
        routes.value()[4].route_type().observed().map(|value| *value.value()),
        Some(podman_lens::NativeNetworkRouteType::Prohibit)
    );
    Ok(())
}

#[tokio::test]
async fn native_network_lease_endpoints_are_independently_optional_effective_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[11] = json(
        r#"{
          "id":"network-1","name":"app",
          "subnets":[
            {"subnet":"192.0.2.0/24","lease_range":{"start_ip":"192.0.2.10"}},
            {"subnet":"198.51.100.0/24","lease_range":{"end_ip":"198.51.100.20"}},
            {"subnet":"203.0.113.0/24","lease_range":{}}
          ]
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Network(network) = inventory
        .section(ResourceKind::Network)
        .ok_or("network section must be present")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode as a network".into());
    };
    let subnets = network.subnets().observed().ok_or("subnets must be observed")?;
    let ranges = subnets
        .value()
        .iter()
        .map(|subnet| subnet.lease_range().observed().ok_or("lease range must be observed"))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(ranges.len(), 3);
    assert_eq!(ranges[0].origin(), ObservationOrigin::Effective);
    assert_eq!(
        ranges[0]
            .value()
            .start_ip()
            .observed()
            .map(|value| value.value().to_string()),
        Some("192.0.2.10".to_owned())
    );
    assert!(matches!(ranges[0].value().end_ip(), ObservationField::Absent));
    assert!(matches!(ranges[1].value().start_ip(), ObservationField::Absent));
    assert_eq!(
        ranges[1]
            .value()
            .end_ip()
            .observed()
            .map(|value| value.value().to_string()),
        Some("198.51.100.20".to_owned())
    );
    assert!(matches!(ranges[2].value().start_ip(), ObservationField::Absent));
    assert!(matches!(ranges[2].value().end_ip(), ObservationField::Absent));
    Ok(())
}

#[tokio::test]
async fn malformed_native_network_lease_members_poison_the_complete_subnet_family()
-> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (
            r#"{"id":"network-1","name":"app","subnets":[{"subnet":"192.0.2.0/24","lease_range":{"start_ip":"192.0.3.10"}}]}"#,
            "$.subnets[0].lease_range",
        ),
        (
            r#"{"id":"network-1","name":"app","subnets":[{"subnet":"192.0.2.0/24","lease_range":{"start_ip":false}}]}"#,
            "$.subnets[0].lease_range.start_ip",
        ),
        (
            r#"{"id":"network-1","name":"app","subnets":[{"subnet":"192.0.2.0/24","lease_range":{"start_ip":"192.0.2.20","end_ip":"192.0.2.10"}}]}"#,
            "$.subnets[0].lease_range",
        ),
    ];
    for (body, path) in cases {
        let mut responses = fixture_responses("6.1.0")?;
        responses[11] = json(body)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory
            .section(ResourceKind::Network)
            .ok_or("network section must be present")?
            .observations()[0];
        let ResourceDetails::Network(network) = observation.details() else {
            return Err("fixture must decode as a network".into());
        };
        assert!(matches!(network.subnets(), ObservationField::Malformed));
        assert!(
            observation
                .header()
                .findings()
                .iter()
                .any(|finding| finding.field_path() == Some(path))
        );
    }
    Ok(())
}

#[tokio::test]
async fn native_network_cidr_preserves_host_bits_and_normalizes_only_for_containment()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[11] = json(
        r#"{
          "id":"network-1","name":"app",
          "subnets":[{
            "subnet":"192.0.2.99/24",
            "gateway":"192.0.2.1",
            "lease_range":{"start_ip":"192.0.2.10","end_ip":"192.0.2.20"}
          }]
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Network(network) = inventory
        .section(ResourceKind::Network)
        .ok_or("network section must be present")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode as a network".into());
    };
    let subnet = &network.subnets().observed().ok_or("subnets must be observed")?.value()[0];
    assert_eq!(
        subnet.cidr().observed().map(|value| value.value().as_str()),
        Some("192.0.2.99/24")
    );
    assert!(subnet.lease_range().observed().is_some());
    Ok(())
}

#[tokio::test]
async fn pod_infra_networking_is_authoritative_and_member_runtime_networking_is_not_promoted()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("5.4.0")?;
    responses[10] = json(
        r#"{
          "Id":"pod-1","Name":"pod-one","CreateInfra":true,
          "InfraConfig":{
            "PortBindings":{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"}]},
            "HostNetwork":false,
            "NoManageResolvConf":false,"NoManageHosts":false,
            "DNSServer":["192.0.2.53"],"DNSSearch":["example.test"],"DNSOption":["ndots:2"],
            "HostAdd":["app.test:192.0.2.10"],"Networks":["app"],"NetworkOptions":{"opaque":"x=y"},
            "StaticIP":"10.88.0.5","StaticMAC":"02:42:ac:11:00:02"
          }
        }"#,
    )?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"a","Pod":"pod-1","NetworkSettings":{"Ports":{"8080/tcp":[{"HostIp":"203.0.113.1","HostPort":"9999"}]},"IPAddress":"203.0.113.2","MacAddress":"02:00:00:00:00:01","Networks":{"wrong":{}}}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Pod(pod) = inventory.section(ResourceKind::Pod).ok_or("pods")?.observations()[0].details()
    else {
        return Err("fixture must decode as a pod".into());
    };
    assert_eq!(pod.create_infra().observed().map(|value| *value.value()), Some(true));
    let networking = pod
        .networking()
        .observed()
        .ok_or("infra networking must be observed")?
        .value();
    assert_eq!(
        networking.port_bindings().observed().map(|value| value.value().len()),
        Some(1)
    );
    assert_eq!(
        networking
            .dns_servers()
            .observed()
            .map(|value| value.value()[0].to_string()),
        Some("192.0.2.53".to_owned())
    );
    assert_eq!(
        networking
            .dns_servers()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert!(matches!(networking.host_entries(), ObservationField::Unmodelled(_)));
    assert_eq!(
        networking
            .networks()
            .observed()
            .map(|value| value.value()[0].reference()),
        Some("app")
    );
    assert_eq!(
        networking.network_options().observed().map(|value| value.value().len()),
        Some(1)
    );
    assert_eq!(
        networking.static_ip().observed().map(|value| value.value().to_string()),
        Some("10.88.0.5".to_owned())
    );
    assert!(matches!(networking.static_mac(), ObservationField::VersionInapplicable));
    let ResourceDetails::Container(member) = inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode as a container".into());
    };
    assert!(matches!(member.networking(), ObservationField::NotApplicable));
    Ok(())
}

#[tokio::test]
async fn unpodded_host_config_networking_is_configured_and_management_gates_are_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
          "Id":"container-a","Name":"a",
          "HostConfig":{
            "CreateNetNS":true,
            "PortBindings":{"53/udp":[{"HostIp":"127.0.0.1","HostPort":"5353"}]},
            "Dns":["192.0.2.53"],"DnsSearch":["example.test"],"DnsOptions":["ndots:2"],
            "ExtraHosts":["host.test:192.0.2.2"]
          }
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Container(container) = inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode as a container".into());
    };
    let networking = container
        .networking()
        .observed()
        .ok_or("configured networking")?
        .value();
    assert_eq!(
        networking
            .create_net_ns()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((true, ObservationOrigin::Configured))
    );
    assert!(matches!(networking.host_network(), ObservationField::NotApplicable));
    assert_eq!(
        networking
            .port_bindings()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(
        networking
            .dns_servers()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert!(matches!(networking.host_entries(), ObservationField::Unmodelled(_)));

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"a","HostConfig":{"CreateNetNS":true,"NoManageResolvConf":true,"NoManageHosts":true,"Dns":["192.0.2.53"],"ExtraHosts":["host.test:192.0.2.2"]}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Container(container) = inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode as a container".into());
    };
    let networking = container
        .networking()
        .observed()
        .ok_or("configured networking")?
        .value();
    assert!(matches!(networking.dns_servers(), ObservationField::NotApplicable));
    assert!(matches!(networking.host_entries(), ObservationField::NotApplicable));
    Ok(())
}

#[tokio::test]
async fn unpodded_network_settings_preserve_effective_attachment_names_and_reject_malformed_maps()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
          "Id":"container-a","Name":"a","HostConfig":{},
          "NetworkSettings":{"Networks":{
            "edge":{"IPAddress":"10.88.0.10","Aliases":["public-api"]},
            "private":{"IPAddress":"10.89.0.10","Aliases":["api"]}
          }}
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Container(container) = inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode as a container".into());
    };
    let networking = container
        .networking()
        .observed()
        .ok_or("standalone networking")?
        .value();
    assert_eq!(
        networking.networks().observed().map(|value| value
            .value()
            .iter()
            .map(podman_lens::NativeResourceReference::reference)
            .collect::<Vec<_>>()),
        Some(vec!["edge", "private"])
    );
    assert_eq!(
        networking.networks().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] =
        json(r#"{"Id":"container-a","Name":"a","HostConfig":{},"NetworkSettings":{"Networks":{"edge":false}}}"#)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0];
    let ResourceDetails::Container(container) = observation.details() else {
        return Err("fixture must decode as a container".into());
    };
    assert!(matches!(container.networking(), ObservationField::Malformed));
    assert_eq!(
        observation
            .findings()
            .iter()
            .filter(|finding| finding.field_path() == Some("$.NetworkSettings.Networks.edge"))
            .count(),
        1,
        "one malformed native field must produce one finding"
    );
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Each alias field state is an independent native boundary.
async fn container_network_aliases_are_effective_attachment_evidence_without_promoting_runtime_ids()
-> Result<(), Box<dyn std::error::Error>> {
    let container_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let other_container_id = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let mut responses = fixture_responses("6.1.0")?;
    responses[2] = json(format!(
        r#"[{{"Id":"{container_id}","Names":["api"]}},{{"Id":"container-z","Names":["z"]}}]"#,
    ))?;
    responses[8] = json(format!(
        r#"{{"Id":"{container_id}","Name":"api","HostConfig":{{}},"NetworkSettings":{{"Networks":{{"edge":{{"Aliases":["{container_id}","0123456789ab","{other_container_id}","fedcba987654","realtime-dev.supabase-realtime"]}}}}}}}}"#,
    ))?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Container(container) = inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode container".into());
    };
    let networking = container.networking().observed().ok_or("networking")?.value();
    assert_eq!(
        networking.networks().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    let attachments = networking
        .network_attachments()
        .observed()
        .ok_or("network attachments")?;
    assert_eq!(attachments.origin(), ObservationOrigin::Effective);
    let aliases = attachments.value()[0].aliases().observed().ok_or("aliases")?;
    assert_eq!(aliases.origin(), ObservationOrigin::Effective);
    assert_eq!(aliases.value()[0].spelling(), container_id);
    assert_eq!(
        aliases.value()[0].field_path(),
        "$.NetworkSettings.Networks.edge.Aliases[0]"
    );
    assert_eq!(
        aliases.value()[0].kind(),
        podman_lens::NativeNetworkAliasKind::RuntimeContainerId
    );
    assert_eq!(aliases.value()[1].spelling(), "0123456789ab");
    assert_eq!(
        aliases.value()[1].kind(),
        podman_lens::NativeNetworkAliasKind::RuntimeContainerId
    );
    assert_eq!(aliases.value()[2].spelling(), other_container_id);
    assert_eq!(
        aliases.value()[2].kind(),
        podman_lens::NativeNetworkAliasKind::EffectiveCandidate
    );
    assert_eq!(aliases.value()[3].spelling(), "fedcba987654");
    assert_eq!(
        aliases.value()[3].kind(),
        podman_lens::NativeNetworkAliasKind::EffectiveCandidate
    );
    assert_eq!(aliases.value()[4].spelling(), "realtime-dev.supabase-realtime");
    assert_eq!(
        aliases.value()[4].kind(),
        podman_lens::NativeNetworkAliasKind::EffectiveCandidate
    );
    let debug = format!("{:?}", aliases.value()[4]);
    assert!(!debug.contains("realtime-dev.supabase-realtime"));
    assert!(!debug.contains("$.NetworkSettings.Networks.edge.Aliases[4]"));
    assert!(
        !inventory
            .section(ResourceKind::Container)
            .ok_or("containers")?
            .observations()[0]
            .header()
            .unmodelled_fields()
            .iter()
            .any(|field| field.path() == "$.NetworkSettings.Networks.edge")
    );

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"api","HostConfig":{},"NetworkSettings":{"Networks":{"edge":{"Aliases":["portable"],"EndpointID":"opaque-runtime-value"}}}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0];
    let ResourceDetails::Container(container) = observation.details() else {
        return Err("fixture must decode container".into());
    };
    assert_eq!(
        container
            .networking()
            .observed()
            .ok_or("networking")?
            .value()
            .network_attachments()
            .observed()
            .ok_or("attachments")?
            .value()[0]
            .aliases()
            .observed()
            .ok_or("aliases")?
            .value()[0]
            .spelling(),
        "portable"
    );
    assert!(
        observation
            .header()
            .unmodelled_fields()
            .iter()
            .any(|field| field.path() == "$.NetworkSettings.Networks.edge")
    );

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"api","HostConfig":{},"NetworkSettings":{"Networks":{"absent":{},"null":{"Aliases":null},"empty":{"Aliases":[]},"unavailable":null}}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Container(container) = inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode container".into());
    };
    let attachments = container
        .networking()
        .observed()
        .ok_or("networking")?
        .value()
        .network_attachments()
        .observed()
        .ok_or("attachments")?;
    let absent = attachments
        .value()
        .iter()
        .find(|attachment| attachment.network().reference() == "absent")
        .ok_or("absent attachment")?;
    let null = attachments
        .value()
        .iter()
        .find(|attachment| attachment.network().reference() == "null")
        .ok_or("null attachment")?;
    let empty = attachments
        .value()
        .iter()
        .find(|attachment| attachment.network().reference() == "empty")
        .ok_or("empty attachment")?;
    let unavailable = attachments
        .value()
        .iter()
        .find(|attachment| attachment.network().reference() == "unavailable")
        .ok_or("unavailable attachment")?;
    assert!(matches!(absent.aliases(), ObservationField::Absent));
    assert!(matches!(null.aliases(), ObservationField::Absent));
    assert!(matches!(unavailable.aliases(), ObservationField::Unavailable));
    let empty_aliases = empty.aliases().observed().ok_or("empty aliases")?;
    assert_eq!(empty_aliases.origin(), ObservationOrigin::Effective);
    assert!(
        empty_aliases.value().is_empty(),
        "empty aliases must remain an empty observation"
    );

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"api","HostConfig":{},"NetworkSettings":{"Networks":{"edge":{"Aliases":["portable",false]}}}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0];
    let ResourceDetails::Container(container) = observation.details() else {
        return Err("fixture must decode container".into());
    };
    let networking = container
        .networking()
        .observed()
        .ok_or("networking must remain usable")?
        .value();
    assert_eq!(
        networking
            .networks()
            .observed()
            .map(|value| value.value()[0].reference()),
        Some("edge")
    );
    assert!(matches!(
        networking
            .network_attachments()
            .observed()
            .ok_or("attachments")?
            .value()[0]
            .aliases(),
        ObservationField::Malformed
    ));
    assert!(observation.findings().iter().any(|finding| {
        finding.code() == DiagnosticCode::ResourceMalformed
            && finding.field_path() == Some("$.NetworkSettings.Networks.edge.Aliases[1]")
    }));

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"api","Pod":"pod-1","HostConfig":{},"NetworkSettings":{"Networks":{"edge":{"Aliases":["portable"]}}}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Container(container) = inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode container".into());
    };
    assert!(matches!(container.networking(), ObservationField::NotApplicable));

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"api","Pod":false,"HostConfig":{},"NetworkSettings":{"Networks":{"edge":{"Aliases":["portable"]}}}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0];
    let ResourceDetails::Container(container) = observation.details() else {
        return Err("fixture must decode container".into());
    };
    assert!(matches!(container.pod_membership(), ObservationField::Malformed));
    let attachments = container
        .networking()
        .observed()
        .ok_or("malformed pod must not discard attachment evidence")?
        .value()
        .network_attachments()
        .observed()
        .ok_or("attachments")?;
    assert_eq!(attachments.value()[0].network().reference(), "edge");
    assert_eq!(
        attachments.value()[0].aliases().observed().ok_or("aliases")?.value()[0].spelling(),
        "portable"
    );
    assert!(observation.findings().iter().any(|finding| {
        finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some("$.Pod")
    }));
    Ok(())
}

#[tokio::test]
async fn unpodded_port_bindings_are_validated_without_a_new_network_namespace_gate()
-> Result<(), Box<dyn std::error::Error>> {
    for create_net_ns in ["", r#""CreateNetNS":false,"#] {
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(format!(
            r#"{{"Id":"container-a","Name":"a","HostConfig":{{{create_net_ns}"PortBindings":{{"53/udp":[{{"HostPort":"5353"}}]}}}}}}"#
        ))?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let ResourceDetails::Container(container) = inventory
            .section(ResourceKind::Container)
            .ok_or("containers")?
            .observations()[0]
            .details()
        else {
            return Err("fixture must decode as a container".into());
        };
        let networking = container
            .networking()
            .observed()
            .ok_or("configured networking")?
            .value();
        assert_eq!(
            networking.port_bindings().observed().map(|value| value.value().len()),
            Some(1)
        );

        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(format!(
            r#"{{"Id":"container-a","Name":"a","HostConfig":{{{create_net_ns}"PortBindings":false}}}}"#
        ))?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory
            .section(ResourceKind::Container)
            .ok_or("containers")?
            .observations()[0];
        let ResourceDetails::Container(container) = observation.details() else {
            return Err("fixture must decode as a container".into());
        };
        assert!(matches!(container.networking(), ObservationField::Malformed));
        assert!(observation.header().findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed
                && finding.field_path() == Some("$.HostConfig.PortBindings")
        }));
    }
    Ok(())
}

#[tokio::test]
async fn infra_configuration_inconsistencies_and_malformed_members_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        r#"{"Id":"pod-1","Name":"pod-one","CreateInfra":true}"#,
        r#"{"Id":"pod-1","Name":"pod-one","CreateInfra":false,"InfraConfig":{}}"#,
        r#"{"Id":"pod-1","Name":"pod-one","InfraConfig":{}}"#,
        r#"{"Id":"pod-1","Name":"pod-one","CreateInfra":true,"InfraConfig":{"PortBindings":{"invalid":[{}]}}}"#,
    ];
    for body in cases {
        let mut responses = fixture_responses("6.1.0")?;
        responses[10] = json(body)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let pod = &inventory.section(ResourceKind::Pod).ok_or("pods")?.observations()[0];
        let ResourceDetails::Pod(pod_details) = pod.details() else {
            return Err("fixture must decode as a pod".into());
        };
        assert!(matches!(pod_details.networking(), ObservationField::Malformed));
        assert!(
            pod.header()
                .findings()
                .iter()
                .any(|finding| { finding.code() == DiagnosticCode::ResourceMalformed })
        );
    }
    Ok(())
}

#[tokio::test]
async fn deprecated_infra_static_ip_covers_all_supported_5_x_patches_and_static_mac_is_never_promoted()
-> Result<(), Box<dyn std::error::Error>> {
    for (version, static_ip_is_applicable) in [("5.8.0", true), ("5.8.6", true), ("5.8.7", true), ("6.0.0", false)] {
        let mut responses = fixture_responses("6.1.0")?;
        responses[0] = LibpodResponse::new(
            200,
            LibpodHeaders::new(vec![LibpodHeader::new("libpod-api-version", version)?]),
            Vec::new(),
        )?;
        responses[1] = json(format!(
            r#"{{"Components":[{{"Name":"Podman Engine","Version":"{version}"}}]}}"#
        ))?;
        responses[10] = json(
            r#"{"Id":"pod-1","Name":"pod-one","CreateInfra":true,"InfraConfig":{"StaticIP":"10.88.0.5","StaticMAC":"02:42:ac:11:00:02"}}"#,
        )?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory.section(ResourceKind::Pod).ok_or("pods")?.observations()[0];
        let ResourceDetails::Pod(pod) = observation.details() else {
            return Err("fixture must decode as a pod".into());
        };
        let networking = pod.networking().observed().ok_or("infra networking")?.value();

        if static_ip_is_applicable {
            assert_eq!(
                networking.static_ip().observed().map(|value| value.value().to_string()),
                Some("10.88.0.5".to_owned()),
                "{version}"
            );
        } else {
            assert!(
                matches!(networking.static_ip(), ObservationField::VersionInapplicable),
                "{version}"
            );
            assert!(observation.header().findings().iter().any(|finding| {
                finding.code() == DiagnosticCode::VersionInapplicableField
                    && finding.field_path() == Some("$.InfraConfig.StaticIP")
            }));
        }
        assert!(
            matches!(networking.static_mac(), ObservationField::VersionInapplicable),
            "{version}"
        );
        assert!(observation.header().findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::VersionInapplicableField
                && finding.field_path() == Some("$.InfraConfig.StaticMAC")
        }));
        assert!(
            !observation
                .header()
                .unmodelled_fields()
                .iter()
                .any(|field| { matches!(field.path(), "$.InfraConfig.StaticIP" | "$.InfraConfig.StaticMAC") })
        );
    }
    Ok(())
}

#[tokio::test]
async fn native_network_route_type_is_version_gated_and_malformed_families_do_not_partial_decode()
-> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (
            "5.4.0",
            11,
            r#"{"id":"network-1","name":"app","routes":[{"destination":"198.51.100.0/24","gateway":"192.0.2.1","route_type":"blackhole"}]}"#,
            true,
        ),
        (
            "6.1.0",
            11,
            r#"{"id":"network-1","name":"app","routes":[{"destination":"198.51.100.0/24","gateway":"192.0.2.1"}]}"#,
            false,
        ),
    ];
    for (version, response_index, body, version_inapplicable) in cases {
        let mut responses = fixture_responses(version)?;
        responses[response_index] = json(body)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory
            .section(ResourceKind::Network)
            .ok_or("network section must be present")?
            .observations()[0];
        let ResourceDetails::Network(network) = observation.details() else {
            return Err("fixture must decode as a network".into());
        };
        let route = &network
            .routes()
            .observed()
            .ok_or("route collection must remain observed")?
            .value()[0];
        if version_inapplicable {
            assert!(matches!(route.route_type(), ObservationField::VersionInapplicable));
            assert!(observation.header().findings().iter().any(|finding| {
                finding.code() == DiagnosticCode::VersionInapplicableField
                    && finding.field_path() == Some("$.routes[0].route_type")
            }));
            assert!(
                observation
                    .header()
                    .unmodelled_fields()
                    .iter()
                    .any(|field| { field.path() == "$.routes[0].route_type" })
            );
        } else {
            assert_eq!(
                route.route_type().observed().map(|value| *value.value()),
                Some(podman_lens::NativeNetworkRouteType::Unicast)
            );
        }
    }

    let malformed_cases = [
        (
            r#"{"id":"network-1","name":"app","subnets":[{"subnet":"192.0.2.0/24","gateway":"2001:db8::1"}]}"#,
            "$.subnets[0].gateway",
        ),
        (
            r#"{"id":"network-1","name":"app","subnets":[{"subnet":"192.0.2.0/24","lease_range":{"start_ip":"192.0.2.20","end_ip":"192.0.2.10"}}]}"#,
            "$.subnets[0].lease_range",
        ),
        (
            r#"{"id":"network-1","name":"app","routes":[{"destination":"192.0.2.0/24","gateway":"192.0.2.1","route_type":"blackhole"}]}"#,
            "$.routes[0].gateway",
        ),
        (
            r#"{"id":"network-1","name":"app","routes":[{"destination":"192.0.2.0/24","gateway":false}]}"#,
            "$.routes[0].gateway",
        ),
    ];
    for (body, path) in malformed_cases {
        let mut responses = fixture_responses("6.1.0")?;
        responses[11] = json(body)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory
            .section(ResourceKind::Network)
            .ok_or("network section must be present")?
            .observations()[0];
        assert!(
            observation
                .header()
                .findings()
                .iter()
                .any(|finding| finding.field_path() == Some(path))
        );
        let ResourceDetails::Network(network) = observation.details() else {
            return Err("fixture must decode as a network".into());
        };
        if path.starts_with("$.subnets") {
            assert!(matches!(network.subnets(), ObservationField::Malformed));
        } else {
            assert!(matches!(network.routes(), ObservationField::Malformed));
        }
    }
    Ok(())
}

#[tokio::test]
async fn podman_five_route_without_gateway_poisons_the_complete_route_family() -> Result<(), Box<dyn std::error::Error>>
{
    // Route type was not a 5.x inspect field, but a missing gateway must still poison the
    // complete static-route family because the effective native route is unicast.
    let mut responses = fixture_responses("5.4.0")?;
    responses[11] = json(r#"{"id":"network-1","name":"app","routes":[{"destination":"198.51.100.0/24"}]}"#)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Network)
        .ok_or("network section must be present")?
        .observations()[0];
    let ResourceDetails::Network(network) = observation.details() else {
        return Err("fixture must decode as a network".into());
    };
    assert!(matches!(network.routes(), ObservationField::Malformed));
    assert!(observation.header().findings().iter().any(|finding| {
        finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some("$.routes[0].gateway")
    }));
    Ok(())
}

#[tokio::test]
async fn unknown_podman_six_route_type_remains_bounded_unmodelled_metadata() -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[11] = json(
        r#"{"id":"network-1","name":"app","routes":[{"destination":"198.51.100.0/24","gateway":"192.0.2.1","route_type":"future-route"}]}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Network)
        .ok_or("network section must be present")?
        .observations()[0];
    let ResourceDetails::Network(network) = observation.details() else {
        return Err("fixture must decode as a network".into());
    };
    let route = &network
        .routes()
        .observed()
        .ok_or("route collection must remain observed")?
        .value()[0];
    assert!(matches!(
        route.route_type(),
        ObservationField::Unmodelled(podman_lens::UnmodelledFieldId::NetworkRoute)
    ));
    assert!(
        observation
            .header()
            .unmodelled_fields()
            .iter()
            .any(|field| field.path() == "$.routes[0].route_type")
    );
    Ok(())
}

#[tokio::test]
async fn explicit_environment_inclusion_is_opaque_and_preserves_duplicate_order()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("5.4.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"a","Config":{"Env":["A=one","A=two"]},"HostConfig":{"MemorySwappiness":null}}"#,
    )?;
    let transport = RecordingTransport::new(responses);
    let inventory = acquire_inventory(&transport, AcquisitionOptions::include_environment_values()).await?;
    let entries = inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations()[0]
        .environment();
    assert_eq!(entries.iter().map(|entry| entry.name()).collect::<Vec<_>>(), ["A", "A"]);
    let EnvironmentValue::Included(value) = entries[0].test_value() else {
        return Err("authorized environment value was unexpectedly redacted".into());
    };
    assert_eq!(value.expose(ToOwned::to_owned), "one");
    assert!(!format!("{value:?} {value}").contains("one"));
    assert!(
        inventory
            .section(ResourceKind::Container)
            .expect("containers")
            .observations()[0]
            .findings()
            .iter()
            .any(|finding| finding.code() == DiagnosticCode::VersionInapplicableField)
    );
    Ok(())
}

#[tokio::test]
async fn malformed_and_duplicate_list_entries_do_not_hide_valid_resources() -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[2] = json(r#"[{"Id":"container-a"},{"Id":"container-a"},{"missing":"id"},{"Id":"container-z"}]"#)?;
    let transport = RecordingTransport::new(responses);
    let inventory = acquire_inventory(&transport, AcquisitionOptions::redacted()).await?;
    let containers = inventory.section(ResourceKind::Container).expect("containers");
    assert_eq!(
        containers.availability(),
        podman_lens::InventorySectionAvailability::Available
    );
    assert_eq!(containers.observations().len(), 2);
    assert_eq!(containers.observations()[0].identity().id(), "container-a");
    assert_eq!(containers.findings().len(), 2);
    assert!(
        containers
            .findings()
            .iter()
            .all(|finding| finding.code() == DiagnosticCode::ResourceMalformed)
    );
    Ok(())
}

#[tokio::test]
async fn unavailable_lists_and_disappeared_inspects_remain_visible_as_partial_inventory()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[4] = status(500)?;
    // Lists remain six responses; network inspection is omitted because the network list failed.
    responses.remove(11);
    responses[8] = status(404)?;
    let transport = RecordingTransport::new(responses);
    let inventory = acquire_inventory(&transport, AcquisitionOptions::redacted()).await?;
    let containers = inventory.section(ResourceKind::Container).expect("containers");
    assert_eq!(containers.observations()[0].state(), ObservationState::Partial);
    assert_eq!(
        containers.observations()[0].findings()[0].code(),
        DiagnosticCode::ResourceUnavailable
    );
    let network = inventory.section(ResourceKind::Network).expect("network");
    assert_ne!(
        network.availability(),
        podman_lens::InventorySectionAvailability::Available
    );
    assert_eq!(network.findings()[0].code(), DiagnosticCode::InventoryHttpStatus);
    assert_eq!(
        inventory.section(ResourceKind::Secret).expect("secrets").availability(),
        podman_lens::InventorySectionAvailability::Available
    );
    Ok(())
}

#[tokio::test]
async fn truncated_and_oversized_raw_list_json_only_malforms_its_section() -> Result<(), Box<dyn std::error::Error>> {
    const PRIVATE_SENTINEL: &str = "RAW_LIST_PRIVATE_SENTINEL";
    for (case, body) in [
        (
            "truncated",
            format!(r#"[{{"Id":"container-a","Private":"{PRIVATE_SENTINEL}"}}"#).into_bytes(),
        ),
        ("oversized", oversized_json_string(PRIVATE_SENTINEL)),
    ] {
        let mut responses = fixture_responses("6.1.0")?;
        responses[2] = json(body)?;
        responses.remove(9);
        responses.remove(8);
        let transport = RecordingTransport::new(responses);
        let inventory = acquire_inventory(&transport, AcquisitionOptions::redacted()).await?;
        let containers = inventory.section(ResourceKind::Container).expect("containers");
        assert_eq!(
            containers.availability(),
            podman_lens::InventorySectionAvailability::Malformed,
            "{case}"
        );
        assert!(containers.observations().is_empty(), "{case}");
        assert_eq!(containers.findings().len(), 1, "{case}");
        assert_eq!(containers.findings()[0].code(), DiagnosticCode::InventoryJson, "{case}");
        assert!(
            inventory
                .sections()
                .iter()
                .filter(|section| section.kind() != ResourceKind::Container)
                .all(|section| section.availability() == podman_lens::InventorySectionAvailability::Available),
            "{case}"
        );
        assert!(
            transport
                .requests()
                .iter()
                .all(|(_, path)| !path.contains("/containers/container-")),
            "{case}"
        );
        assert!(!format!("{inventory:?}").contains(PRIVATE_SENTINEL), "{case}");
    }
    Ok(())
}

#[tokio::test]
async fn truncated_and_oversized_raw_inspect_json_retains_a_safe_partial_identity()
-> Result<(), Box<dyn std::error::Error>> {
    const PRIVATE_SENTINEL: &str = "RAW_INSPECT_PRIVATE_SENTINEL";
    for (case, body) in [
        (
            "truncated",
            format!(r#"{{"Id":"container-a","Private":"{PRIVATE_SENTINEL}""#).into_bytes(),
        ),
        ("oversized", oversized_json_string(PRIVATE_SENTINEL)),
    ] {
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(body)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let containers = inventory.section(ResourceKind::Container).expect("containers");
        assert_eq!(
            containers.availability(),
            podman_lens::InventorySectionAvailability::Available,
            "{case}"
        );
        let observation = &containers.observations()[0];
        assert_eq!(observation.identity().id(), "container-a", "{case}");
        assert_eq!(
            observation.header().state(),
            podman_lens::ResourceObservationState::Malformed,
            "{case}"
        );
        assert!(!observation.unknown_fields_complete(), "{case}");
        assert!(
            observation
                .findings()
                .iter()
                .any(|finding| finding.code() == DiagnosticCode::InventoryJson),
            "{case}"
        );
        let sibling = containers
            .observations()
            .iter()
            .find(|candidate| candidate.identity().id() == "container-z")
            .ok_or("container-z must remain present")?;
        assert_eq!(
            sibling.header().state(),
            podman_lens::ResourceObservationState::Complete,
            "{case}"
        );
        assert!(!format!("{inventory:?}").contains(PRIVATE_SENTINEL), "{case}");
    }
    Ok(())
}

#[tokio::test]
async fn inventory_json_content_type_is_case_insensitive_and_allows_parameters_for_lists_and_inspects()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    for response_index in [2, 8] {
        let body = responses[response_index].body().to_vec();
        responses[response_index] = json_with_content_types(body, &["Application/Json; charset=utf-8"])?;
    }
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let containers = inventory.section(ResourceKind::Container).expect("containers");
    assert_eq!(
        containers.availability(),
        podman_lens::InventorySectionAvailability::Available
    );
    assert_eq!(containers.observations()[0].state(), ObservationState::Complete);
    Ok(())
}

#[tokio::test]
async fn missing_duplicate_or_non_json_content_type_is_structured_for_lists_and_inspects()
-> Result<(), Box<dyn std::error::Error>> {
    for (case, content_types) in [
        ("missing", Vec::new()),
        ("duplicate", vec!["application/json", "application/json"]),
        ("non-json", vec!["text/plain"]),
    ] {
        let mut list_responses = fixture_responses("6.1.0")?;
        let list_body = list_responses[2].body().to_vec();
        list_responses[2] = json_with_content_types(list_body, &content_types)?;
        list_responses.remove(9);
        list_responses.remove(8);
        let inventory =
            acquire_inventory(&RecordingTransport::new(list_responses), AcquisitionOptions::redacted()).await?;
        let containers = inventory.section(ResourceKind::Container).expect("containers");
        assert_eq!(
            containers.availability(),
            podman_lens::InventorySectionAvailability::Malformed,
            "{case} list"
        );
        assert_eq!(containers.findings().len(), 1, "{case} list");
        assert!(containers.observations().is_empty(), "{case} list");
        assert_eq!(
            containers.findings()[0].code(),
            DiagnosticCode::InventoryShape,
            "{case} list"
        );
        assert!(
            inventory
                .sections()
                .iter()
                .filter(|section| section.kind() != ResourceKind::Container)
                .all(|section| section.availability() == podman_lens::InventorySectionAvailability::Available),
            "{case} list"
        );

        let mut inspect_responses = fixture_responses("6.1.0")?;
        let inspect_body = inspect_responses[8].body().to_vec();
        inspect_responses[8] = json_with_content_types(inspect_body, &content_types)?;
        let inventory = acquire_inventory(
            &RecordingTransport::new(inspect_responses),
            AcquisitionOptions::redacted(),
        )
        .await?;
        let containers = inventory.section(ResourceKind::Container).expect("containers");
        assert_eq!(
            containers.availability(),
            podman_lens::InventorySectionAvailability::Available,
            "{case} inspect"
        );
        let observation = &containers.observations()[0];
        assert_eq!(observation.identity().id(), "container-a", "{case} inspect");
        assert_eq!(
            observation.header().state(),
            podman_lens::ResourceObservationState::Malformed,
            "{case} inspect"
        );
        assert!(!observation.unknown_fields_complete(), "{case} inspect");
        assert!(
            observation
                .findings()
                .iter()
                .any(|finding| finding.code() == DiagnosticCode::InventoryShape),
            "{case} inspect"
        );
        let sibling = containers
            .observations()
            .iter()
            .find(|candidate| candidate.identity().id() == "container-z")
            .ok_or("container-z must remain present")?;
        assert_eq!(
            sibling.header().state(),
            podman_lens::ResourceObservationState::Complete,
            "{case} inspect"
        );
    }
    Ok(())
}

#[tokio::test]
async fn every_list_status_and_shape_failure_leaves_only_its_section_unavailable()
-> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (2, ResourceKind::Container, vec![9, 8], "{}"),
        (3, ResourceKind::Pod, vec![10], "{}"),
        (4, ResourceKind::Network, vec![11], "{}"),
        (5, ResourceKind::Volume, vec![12], r#"{"Volumes":{}}"#),
        (6, ResourceKind::Image, vec![13], "{}"),
        (7, ResourceKind::Secret, vec![14], "{}"),
    ];
    for (list_index, kind, mut inspections, malformed_body) in cases {
        for replacement in [status(503)?, json(malformed_body)?] {
            let mut responses = fixture_responses("6.1.0")?;
            responses[list_index] = replacement.clone();
            inspections.sort_unstable_by(|left, right| right.cmp(left));
            for inspection in &inspections {
                responses.remove(*inspection);
            }
            let inventory =
                acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
            let section = inventory.section(kind).expect("fixed section");
            assert_ne!(
                section.availability(),
                podman_lens::InventorySectionAvailability::Available,
                "{kind:?} must be unavailable"
            );
            assert_eq!(section.findings().len(), 1);
            assert!(
                inventory
                    .sections()
                    .iter()
                    .filter(|section| section.kind() != kind)
                    .all(|section| section.availability() == podman_lens::InventorySectionAvailability::Available)
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn every_inspect_status_and_shape_failure_retains_a_partial_stable_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (8, ResourceKind::Container),
        (10, ResourceKind::Pod),
        (11, ResourceKind::Network),
        (12, ResourceKind::Volume),
        (13, ResourceKind::Image),
        (14, ResourceKind::Secret),
    ];
    for (response_index, kind) in cases {
        for replacement in [status(503)?, json("{}")?] {
            let mut responses = fixture_responses("6.1.0")?;
            responses[response_index] = replacement;
            let inventory =
                acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
            let record = &inventory.section(kind).expect("fixed section").observations()[0];
            assert_eq!(
                record.state(),
                ObservationState::Partial,
                "{kind:?} must remain partial"
            );
            assert!(
                !record.identity().id().is_empty(),
                "a partial observation must retain an ID"
            );
            assert!(
                !record.unknown_fields_complete(),
                "{kind:?} partial records cannot claim exhaustive unknown metadata"
            );
            assert!(
                record
                    .findings()
                    .iter()
                    .any(|finding| finding.code() == DiagnosticCode::ResourceUnavailable
                        || finding.code() == DiagnosticCode::InventoryHttpStatus
                        || finding.code() == DiagnosticCode::InventoryShape
                        || finding.code() == DiagnosticCode::ResourceMalformed)
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn modeled_nested_boundaries_report_the_precise_path_without_hiding_the_record()
-> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (
            8,
            ResourceKind::Container,
            r#"{"Id":"container-a","Name":"a","Config":{"Env":false}}"#,
            "$.Config.Env",
        ),
        (
            8,
            ResourceKind::Container,
            r#"{"Id":"container-a","Name":"a","NetworkSettings":{"Networks":{"app":false}}}"#,
            "$.NetworkSettings.Networks.app",
        ),
        (
            8,
            ResourceKind::Container,
            r#"{"Id":"container-a","Name":"a","Mounts":[false]}"#,
            "$.Mounts",
        ),
        (
            8,
            ResourceKind::Container,
            r#"{"Id":"container-a","Name":"a","Dependencies":[false]}"#,
            "$.Dependencies",
        ),
        (
            8,
            ResourceKind::Container,
            r#"{"Id":"container-a","Name":"a","Config":{"Secrets":[false]}}"#,
            "$.Config.Secrets",
        ),
        (
            10,
            ResourceKind::Pod,
            r#"{"Id":"pod-1","Name":"pod-one","Containers":[false]}"#,
            "$.Containers",
        ),
        (
            10,
            ResourceKind::Pod,
            r#"{"Id":"pod-1","Name":"pod-one","CreateInfra":true,"InfraConfig":false}"#,
            "$.InfraConfig",
        ),
        (
            11,
            ResourceKind::Network,
            r#"{"id":"network-1","name":"app","internal":"yes"}"#,
            "$.internal",
        ),
        (
            11,
            ResourceKind::Network,
            r#"{"id":"network-1","name":"app","options":false}"#,
            "$.options",
        ),
        (
            11,
            ResourceKind::Network,
            r#"{"id":"network-1","name":"app","subnets":[false]}"#,
            "$.subnets",
        ),
        (
            13,
            ResourceKind::Image,
            r#"{"Id":"sha256:abc","RepoTags":["image:latest"],"Config":false}"#,
            "$.Config",
        ),
        (
            14,
            ResourceKind::Secret,
            r#"{"ID":"secret-1","Spec":{"Name":"db-password","Driver":false}}"#,
            "$.Spec.Driver",
        ),
    ];
    for (response_index, kind, body, expected_path) in cases {
        let mut responses = fixture_responses("6.1.0")?;
        responses[response_index] = json(body)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let record = &inventory.section(kind).expect("fixed section").observations()[0];
        assert_eq!(record.state(), ObservationState::Complete);
        assert!(record.findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some(expected_path)
        }));
    }
    Ok(())
}

#[tokio::test]
async fn malformed_labels_are_local_to_every_typed_resource_observation() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (8, ResourceKind::Container, "/Config", "Labels", "$.Config.Labels"),
        (10, ResourceKind::Pod, "", "Labels", "$.Labels"),
        (11, ResourceKind::Network, "", "labels", "$.labels"),
        (12, ResourceKind::Volume, "", "Labels", "$.Labels"),
        (13, ResourceKind::Image, "", "Labels", "$.Labels"),
        (14, ResourceKind::Secret, "/Spec", "Labels", "$.Spec.Labels"),
    ];
    for (response_index, kind, parent, label_key, expected_path) in cases {
        let mut responses = fixture_responses("6.1.0")?;
        let mut body: Value = serde_json::from_slice(responses[response_index].body())?;
        let object = if parent.is_empty() {
            body.as_object_mut().ok_or("fixture response must be an object")?
        } else {
            body.pointer_mut(parent)
                .and_then(Value::as_object_mut)
                .ok_or("fixture label parent must be an object")?
        };
        object.insert(label_key.to_owned(), Value::Bool(false));
        responses[response_index] = json(serde_json::to_vec(&body)?)?;

        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory.section(kind).expect("fixed resource section").observations()[0];
        assert_eq!(observation.state(), ObservationState::Complete, "{kind:?}");
        let labels = match observation.details() {
            ResourceDetails::Container(value) => value.labels(),
            ResourceDetails::Pod(value) => value.labels(),
            ResourceDetails::Network(value) => value.labels(),
            ResourceDetails::Volume(value) => value.labels(),
            ResourceDetails::Image(value) => value.labels(),
            ResourceDetails::Secret(value) => value.labels(),
            _ => panic!("future details variant has no labels"),
        };
        assert!(matches!(labels, ObservationField::Malformed), "{kind:?}");
        assert!(observation.findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some(expected_path)
        }));
    }

    let mut responses = fixture_responses("6.1.0")?;
    let mut body: Value = serde_json::from_slice(responses[8].body())?;
    body["Config"]["Labels"] = Value::Bool(false);
    responses[8] = json(serde_json::to_vec(&body)?)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let container = &inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations()[0];
    let ResourceDetails::Container(details) = container.details() else {
        return Err("container fixture must decode as a container".into());
    };
    assert!(details.configured_image().is_observed());
    assert!(details.local_image_id().is_observed());
    assert!(details.environment().is_observed());
    Ok(())
}

#[tokio::test]
async fn malformed_enclosing_config_marks_every_modeled_child_malformed() -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(r#"{"Id":"container-a","Name":"a","Config":false}"#)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let container = &inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations()[0];
    let ResourceDetails::Container(details) = container.details() else {
        return Err("fixture must remain a container".into());
    };
    assert!(matches!(details.labels(), ObservationField::Malformed));
    assert!(matches!(details.environment(), ObservationField::Malformed));
    assert!(
        container
            .findings()
            .iter()
            .any(|finding| finding.field_path() == Some("$.Config"))
    );

    let mut responses = fixture_responses("6.1.0")?;
    responses[13] = json(r#"{"Id":"sha256:abc","RepoTags":["example.invalid/image:1"],"Config":false}"#)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let image = &inventory.section(ResourceKind::Image).expect("images").observations()[0];
    let ResourceDetails::Image(details) = image.details() else {
        return Err("fixture must remain an image".into());
    };
    assert!(matches!(details.environment(), ObservationField::Malformed));
    assert!(
        image
            .findings()
            .iter()
            .any(|finding| finding.field_path() == Some("$.Config"))
    );
    Ok(())
}

#[tokio::test]
async fn environment_boundaries_preserve_valid_entries_and_report_every_bad_occurrence()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] =
        json(r#"{"Id":"container-a","Name":"a","Config":{"Env":["NO_EQUALS","=empty",7,"A=value=with=equals"]}}"#)?;
    let inventory = acquire_inventory(
        &RecordingTransport::new(responses),
        AcquisitionOptions::include_environment_values(),
    )
    .await?;
    let record = &inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations()[0];
    let ResourceDetails::Container(details) = record.details() else {
        return Err("fixture must remain a container observation".into());
    };
    assert!(matches!(details.environment(), ObservationField::Malformed));
    assert!(
        record.environment().is_empty(),
        "malformed environment data must produce no entries"
    );
    let malformed = record
        .findings()
        .iter()
        .filter(|finding| finding.code() == DiagnosticCode::EnvironmentMalformed)
        .collect::<Vec<_>>();
    assert_eq!(malformed.len(), 3);
    assert!(
        malformed
            .iter()
            .all(|finding| finding.field_path() == Some("$.Config.Env"))
    );
    assert_eq!(
        malformed.iter().map(|finding| finding.occurrence()).collect::<Vec<_>>(),
        vec![Some(0), Some(1), Some(2)]
    );
    Ok(())
}

#[tokio::test]
async fn memory_swappiness_normalizes_system_default_and_rejects_invalid_values()
-> Result<(), Box<dyn std::error::Error>> {
    let inventory = acquire_inventory(
        &RecordingTransport::new(fixture_responses("5.4.0")?),
        AcquisitionOptions::redacted(),
    )
    .await?;
    assert!(
        matches!(
            container_memory_field(
                &inventory
                    .section(ResourceKind::Container)
                    .expect("containers")
                    .observations()[0]
            ),
            ObservationField::Absent
        ),
        "the reviewed Podman 5.4 fixture uses the valid system-default sentinel"
    );

    let mut responses = fixture_responses("5.4.0")?;
    responses[8] = json(r#"{"Id":"container-a","Name":"a","HostConfig":{"MemorySwappiness":null}}"#)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    assert!(matches!(
        container_memory_field(
            &inventory
                .section(ResourceKind::Container)
                .expect("containers")
                .observations()[0]
        ),
        ObservationField::VersionInapplicable
    ));

    for version in ["5.4.0", "6.1.0"] {
        let mut responses = fixture_responses(version)?;
        responses[8] = json(r#"{"Id":"container-a","Name":"a","HostConfig":{"MemorySwappiness":-1}}"#)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory
            .section(ResourceKind::Container)
            .expect("containers")
            .observations()[0];
        assert!(matches!(container_memory_field(observation), ObservationField::Absent));
        assert!(
            !observation.findings().iter().any(|finding| {
                matches!(
                    finding.code(),
                    DiagnosticCode::ResourceMalformed | DiagnosticCode::VersionInapplicableField
                )
            }),
            "Podman {version} system-default sentinel must not become a loss finding"
        );
    }

    for invalid in ["\"not-a-number\"", "true", "-2", "101"] {
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(format!(
            r#"{{"Id":"container-a","Name":"a","HostConfig":{{"MemorySwappiness":{invalid}}}}}"#
        ))?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        assert!(
            inventory
                .section(ResourceKind::Container)
                .expect("containers")
                .observations()[0]
                .findings()
                .iter()
                .any(|finding| finding.code() == DiagnosticCode::ResourceMalformed)
        );
    }

    let inventory = acquire_inventory(
        &RecordingTransport::new(fixture_responses("6.1.0")?),
        AcquisitionOptions::redacted(),
    )
    .await?;
    assert!(
        !inventory
            .section(ResourceKind::Container)
            .expect("containers")
            .observations()[0]
            .findings()
            .iter()
            .any(|finding| finding.code() == DiagnosticCode::VersionInapplicableField)
    );
    Ok(())
}

#[tokio::test]
async fn public_typed_observations_exercise_every_field_state_without_promoting_unmodelled_data()
-> Result<(), Box<dyn std::error::Error>> {
    let observed = acquire_inventory(
        &RecordingTransport::new(fixture_responses("6.1.0")?),
        AcquisitionOptions::redacted(),
    )
    .await?;
    assert!(matches!(
        container_memory_field(&observed.section(ResourceKind::Container).expect("containers").observations()[0]),
        ObservationField::Observed(value) if *value.value() == 10
    ));

    for body in [
        r#"{"Id":"container-a","Name":"a"}"#,
        r#"{"Id":"container-a","Name":"a","HostConfig":null}"#,
        r#"{"Id":"container-a","Name":"a","HostConfig":{}}"#,
    ] {
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(body)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        assert!(matches!(
            container_memory_field(
                &inventory
                    .section(ResourceKind::Container)
                    .expect("containers")
                    .observations()[0]
            ),
            ObservationField::Absent
        ));
    }

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = status(404)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    assert!(matches!(
        container_memory_field(
            &inventory
                .section(ResourceKind::Container)
                .expect("containers")
                .observations()[0]
        ),
        ObservationField::Unavailable
    ));

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(r#"{"Id":"container-a","Name":"a","HostConfig":{"MemorySwappiness":false}}"#)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    assert!(matches!(
        container_memory_field(
            &inventory
                .section(ResourceKind::Container)
                .expect("containers")
                .observations()[0]
        ),
        ObservationField::Malformed
    ));

    let mut responses = fixture_responses("5.4.0")?;
    responses[8] = json(r#"{"Id":"container-a","Name":"a","HostConfig":{"MemorySwappiness":null}}"#)?;
    let version_inapplicable =
        acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    assert!(matches!(
        container_memory_field(
            &version_inapplicable
                .section(ResourceKind::Container)
                .expect("containers")
                .observations()[0]
        ),
        ObservationField::VersionInapplicable
    ));

    assert!(matches!(
        container_memory_field(
            &observed
                .section(ResourceKind::Container)
                .expect("containers")
                .observations()[1]
        ),
        ObservationField::Absent
    ));

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(r#"{"Id":"container-a","Name":"a","HostConfig":{"NanoCpus":1}}"#)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations()[0];
    assert!(matches!(container_memory_field(observation), ObservationField::Absent));
    assert!(
        observation
            .header()
            .unmodelled_fields()
            .iter()
            .any(|field| field.path() == "$.HostConfig.NanoCpus")
    );
    Ok(())
}

#[tokio::test]
async fn typed_section_and_resource_availability_preserve_their_failure_cause() -> Result<(), Box<dyn std::error::Error>>
{
    let mut responses = fixture_responses("6.1.0")?;
    responses[2] = status(500)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    assert_eq!(
        inventory
            .section(ResourceKind::Container)
            .expect("containers")
            .availability(),
        podman_lens::InventorySectionAvailability::Unavailable
    );

    let mut responses = fixture_responses("6.1.0")?;
    responses[2] = json("false")?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    assert_eq!(
        inventory
            .section(ResourceKind::Container)
            .expect("containers")
            .availability(),
        podman_lens::InventorySectionAvailability::Malformed
    );

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json("false")?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations()[0];
    assert_eq!(
        observation.header().state(),
        podman_lens::ResourceObservationState::Malformed
    );
    assert!(matches!(
        container_memory_field(observation),
        ObservationField::Malformed
    ));
    Ok(())
}

#[tokio::test]
async fn volume_owner_ids_preserve_absence_zero_bounds_and_unavailability() -> Result<(), Box<dyn std::error::Error>> {
    let inventory = acquire_inventory(
        &RecordingTransport::new(fixture_responses("6.1.0")?),
        AcquisitionOptions::redacted(),
    )
    .await?;
    let observation = &inventory.section(ResourceKind::Volume).expect("volumes").observations()[0];
    let (uid, gid) = volume_owner_fields(observation);
    assert!(matches!(
        uid,
        ObservationField::Observed(value)
            if matches!(value.value(), podman_lens::VolumeOwnerIdWireValue::WireAbsentMayMeanZero)
                && value.origin() == ObservationOrigin::Effective
    ));
    assert!(matches!(
        gid,
        ObservationField::Observed(value)
            if matches!(value.value(), podman_lens::VolumeOwnerIdWireValue::WireAbsentMayMeanZero)
                && value.origin() == ObservationOrigin::Effective
    ));
    assert_eq!(
        observation
            .header()
            .findings()
            .iter()
            .filter(|finding| finding.code() == DiagnosticCode::VolumeOwnerDefaultAmbiguous)
            .count(),
        2
    );

    for (wire, expected) in [("0", 0_u32), ("42", 42_u32)] {
        let mut responses = fixture_responses("6.1.0")?;
        responses[12] = json(format!(r#"{{"Name":"database-data","UID":{wire},"GID":{wire}}}"#))?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory.section(ResourceKind::Volume).expect("volumes").observations()[0];
        for field in [volume_owner_fields(observation).0, volume_owner_fields(observation).1] {
            assert!(matches!(
                field,
                ObservationField::Observed(value)
                    if matches!(value.value(), podman_lens::VolumeOwnerIdWireValue::Explicit(id) if id.get() == expected)
                        && value.origin() == ObservationOrigin::Effective
            ));
        }
    }

    for wire in ["null", "false", "-1", "4294967296"] {
        let mut responses = fixture_responses("6.1.0")?;
        responses[12] = json(format!(r#"{{"Name":"database-data","UID":{wire},"GID":{wire}}}"#))?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory.section(ResourceKind::Volume).expect("volumes").observations()[0];
        let (uid, gid) = volume_owner_fields(observation);
        assert!(matches!(uid, ObservationField::Malformed), "UID {wire}");
        assert!(matches!(gid, ObservationField::Malformed), "GID {wire}");
    }

    let mut responses = fixture_responses("6.1.0")?;
    responses[12] = status(404)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory.section(ResourceKind::Volume).expect("volumes").observations()[0];
    let (uid, gid) = volume_owner_fields(observation);
    assert!(matches!(uid, ObservationField::Unavailable));
    assert!(matches!(gid, ObservationField::Unavailable));
    Ok(())
}

#[tokio::test]
async fn host_config_members_not_yet_modeled_are_retained_as_unknown_metadata() -> Result<(), Box<dyn std::error::Error>>
{
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"a","HostConfig":{"MemorySwappiness":10,"NanoCpus":2000000000,"LogConfig":{"Type":"journald"}}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let record = &inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations()[0];
    assert_eq!(record.memory_swappiness(), Some(10));
    assert_eq!(
        record
            .unknown_fields()
            .iter()
            .map(podman_lens::UnmodelledField::path)
            .collect::<Vec<_>>(),
        ["$.HostConfig.NanoCpus"]
    );
    assert!(record.unknown_fields_complete());
    assert!(
        record
            .findings()
            .iter()
            .filter(|finding| finding.code() == DiagnosticCode::NativeFieldUnsupported)
            .all(|finding| matches!(finding.field_path(), Some("$.HostConfig.NanoCpus")))
    );
    Ok(())
}

#[tokio::test]
async fn secret_driver_is_modeled_without_unsupported_metadata() -> Result<(), Box<dyn std::error::Error>> {
    for version in ["5.4.0", "6.1.0"] {
        let mut responses = fixture_responses(version)?;
        responses[14] =
            json(r#"{"ID":"secret-1","Spec":{"Name":"database-password","Driver":{"Name":"file","Options":{}}}}"#)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let record = &inventory.section(ResourceKind::Secret).expect("secrets").observations()[0];
        assert_eq!(record.secret_driver(), Some("file"), "{version}");
        assert!(
            !record
                .unknown_fields()
                .iter()
                .any(|field| field.path() == "$.Spec.Driver"),
            "{version} must not classify Secret.Spec.Driver as unsupported"
        );
    }
    Ok(())
}

#[tokio::test]
async fn secret_payload_is_discarded_from_metadata_inspection() -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[14] = json(
        r#"{"ID":"secret-1","Spec":{"Name":"database-password","SecretData":"must-not-be-retained"},"SecretData":"must-not-be-retained"}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let record = &inventory.section(ResourceKind::Secret).expect("secrets").observations()[0];
    assert!(
        record
            .findings()
            .iter()
            .any(|finding| finding.code() == DiagnosticCode::SecretPayloadDiscarded)
    );
    assert!(!format!("{record:?}").contains("must-not-be-retained"));
    Ok(())
}

#[tokio::test]
async fn unknown_fields_are_bounded_per_record_and_across_the_inventory() -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    let mut record = serde_json::json!({"Id": "container-a", "Name": "a"});
    let object = record.as_object_mut().expect("object fixture");
    for index in 0..129 {
        object.insert(format!("Unknown{index}"), Value::Bool(true));
    }
    responses[8] = json(serde_json::to_vec(&record)?)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let record = &inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations()[0];
    assert_eq!(
        record.unknown_fields().len(),
        podman_lens::MAX_UNKNOWN_FIELDS_PER_RECORD
    );
    assert!(
        record
            .findings()
            .iter()
            .any(|finding| finding.code() == DiagnosticCode::UnknownFieldOverflow)
    );
    assert!(!record.unknown_fields_complete());

    let mut responses = fixture_responses("6.1.0")?;
    let ids = (0..17).map(|index| format!("container-{index:02}")).collect::<Vec<_>>();
    responses[13] = json(r#"{"Id":"sha256:abc","RepoTags":["image:latest"],"LaterKindEvidence":true}"#)?;
    responses[2] = json(serde_json::to_vec(
        &ids.iter().map(|id| serde_json::json!({"Id": id})).collect::<Vec<_>>(),
    )?)?;
    responses.remove(9);
    responses.remove(8);
    for (offset, id) in ids.iter().enumerate() {
        let mut record = serde_json::json!({"Id": id});
        let object = record.as_object_mut().expect("object fixture");
        for field in 0..podman_lens::MAX_UNKNOWN_FIELDS_PER_RECORD {
            object.insert(format!("Unknown{field}"), Value::Number(1.into()));
        }
        responses.insert(8 + offset, json(serde_json::to_vec(&record)?)?);
    }
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let records = inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations();
    let retained_container_fields = records
        .iter()
        .map(|record| record.unknown_fields().len())
        .sum::<usize>();
    assert!(retained_container_fields < podman_lens::MAX_UNKNOWN_FIELDS_PER_INVENTORY);
    assert!(
        !records[0].unknown_fields().is_empty(),
        "the first record must retain unknown field metadata"
    );
    assert!(records.iter().any(|record| record.unknown_fields().is_empty()));
    let image = &inventory
        .section(ResourceKind::Image)
        .ok_or("image section")?
        .observations()[0];
    assert!(
        image
            .unknown_fields()
            .iter()
            .any(|field| field.path() == "$.LaterKindEvidence")
    );
    assert!(
        inventory
            .observations()
            .map(|record| record.unknown_fields().len())
            .sum::<usize>()
            <= podman_lens::MAX_UNKNOWN_FIELDS_PER_INVENTORY
    );
    assert!(records.iter().any(|record| {
        record
            .findings()
            .iter()
            .any(|finding| finding.code() == DiagnosticCode::UnknownFieldOverflow)
    }));
    assert!(records.iter().any(|record| !record.unknown_fields_complete()));
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One synthetic response proves every closed runtime-only family together.
async fn known_runtime_projection_fields_do_not_consume_unmodelled_retention() -> Result<(), Box<dyn std::error::Error>>
{
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
          "Id":"container-a","Name":"a",
          "AppArmorProfile":"runtime-default","Args":["serve"],"BoundingCaps":["CAP_CHOWN"],
          "ConmonPidFile":"/runtime/conmon.pid","Created":"synthetic-time","Driver":"overlay",
          "EffectiveCaps":["CAP_CHOWN"],"ExecIDs":["runtime-exec"],"ExitCommand":["cleanup"],
          "GraphDriver":{"Name":"overlay"},"HostnamePath":"/runtime/hostname","HostsPath":"/runtime/hosts",
          "LockNumber":7,"MountLabel":"runtime-label","Namespace":"runtime-namespace",
          "OCIConfigPath":"/runtime/config.json","OCIRuntime":"crun","Path":"/usr/bin/serve",
          "PidFile":"/runtime/pid","ProcessLabel":"runtime-process-label","ResolvConfPath":"/runtime/resolv.conf",
          "RestartCount":2,"Rootfs":"/runtime/rootfs","SizeRootFs":10,"SizeRw":2,
          "State":{"Status":"running"},"StaticDir":"/runtime/static",
          "Config":{"Annotations":{"example.invalid/intent":"retained-as-unmodelled"}}
        }"#,
    )?;
    responses[11] = json(
        r#"{"id":"network-1","name":"app","containers":{"runtime":{}},"created":"synthetic-time","driver":"bridge"}"#,
    )?;
    responses[12] = json(
        r#"{"Name":"database-data","LockNumber":3,"MountCount":2,"Mountpoint":"/runtime/volume","NeedsChown":false,"NeedsCopyUp":false,"Scope":"local","Options":{"device":"synthetic"}}"#,
    )?;
    responses[13] = json(
        r#"{"Id":"sha256:abc","GraphDriver":{"Name":"overlay"},"History":[],"NamesHistory":[],"Parent":"sha256:parent","RootFS":{"Type":"layers"},"Size":10,"VirtualSize":10,"Version":"synthetic-builder","Comment":"retained-as-unmodelled"}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("container section")?
        .observations()[0];
    assert!(observation.unknown_fields().iter().all(|field| !matches!(
        field.path(),
        "$.AppArmorProfile"
            | "$.Args"
            | "$.BoundingCaps"
            | "$.ConmonPidFile"
            | "$.Created"
            | "$.Driver"
            | "$.EffectiveCaps"
            | "$.ExecIDs"
            | "$.ExitCommand"
            | "$.GraphDriver"
            | "$.HostnamePath"
            | "$.HostsPath"
            | "$.LockNumber"
            | "$.MountLabel"
            | "$.Namespace"
            | "$.OCIConfigPath"
            | "$.OCIRuntime"
            | "$.Path"
            | "$.PidFile"
            | "$.ProcessLabel"
            | "$.ResolvConfPath"
            | "$.RestartCount"
            | "$.Rootfs"
            | "$.SizeRootFs"
            | "$.SizeRw"
            | "$.State"
            | "$.StaticDir"
    )));
    assert!(
        observation
            .unknown_fields()
            .iter()
            .any(|field| field.path() == "$.Config.Annotations")
    );
    let debug = format!("{observation:?}");
    for runtime_value in ["/runtime/conmon.pid", "runtime-exec", "/runtime/rootfs"] {
        assert!(!debug.contains(runtime_value));
    }
    let network = &inventory
        .section(ResourceKind::Network)
        .ok_or("network section")?
        .observations()[0];
    assert!(
        network
            .unknown_fields()
            .iter()
            .all(|field| { !matches!(field.path(), "$.containers" | "$.created") })
    );
    assert!(network.unknown_fields().iter().any(|field| field.path() == "$.driver"));
    let volume = &inventory
        .section(ResourceKind::Volume)
        .ok_or("volume section")?
        .observations()[0];
    assert!(volume.unknown_fields().iter().all(|field| {
        !matches!(
            field.path(),
            "$.LockNumber" | "$.MountCount" | "$.Mountpoint" | "$.NeedsChown" | "$.NeedsCopyUp" | "$.Scope"
        )
    }));
    assert!(volume.unknown_fields().iter().any(|field| field.path() == "$.Options"));
    let image = &inventory
        .section(ResourceKind::Image)
        .ok_or("image section")?
        .observations()[0];
    assert!(image.unknown_fields().iter().all(|field| {
        !matches!(
            field.path(),
            "$.GraphDriver"
                | "$.History"
                | "$.NamesHistory"
                | "$.Parent"
                | "$.RootFS"
                | "$.Size"
                | "$.VirtualSize"
                | "$.Version"
        )
    }));
    assert!(image.unknown_fields().iter().any(|field| field.path() == "$.Comment"));
    Ok(())
}

#[tokio::test]
async fn reconciliation_keeps_member_runtime_networks_out_of_pod_topology() -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"a","Image":"sha256:abc","ImageName":"image:latest","Pod":"pod-one","NetworkSettings":{"Networks":{"missing-network":{}}}}"#,
    )?;
    responses[10] = json(r#"{"Id":"pod-1","Name":"pod-one","Containers":[{"Id":"a"}]}"#)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let containers = inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations();
    let first = &containers[0];
    assert!(
        first
            .findings()
            .iter()
            .all(|finding| finding.code() != DiagnosticCode::UnresolvedRelationship)
    );
    assert!(
        first
            .findings()
            .iter()
            .all(|finding| finding.code() != DiagnosticCode::PodMembershipConflict)
    );
    assert!(
        inventory.section(ResourceKind::Pod).expect("pods").observations()[0]
            .findings()
            .iter()
            .all(|finding| finding.code() != DiagnosticCode::PodMembershipConflict)
    );

    let mut responses = fixture_responses("6.1.0")?;
    responses[10] = json(r#"{"Id":"pod-1","Name":"pod-one","Containers":[{"Id":"container-z"}]}"#)?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    assert!(
        inventory.section(ResourceKind::Pod).expect("pods").observations()[0]
            .findings()
            .iter()
            .any(|finding| finding.code() == DiagnosticCode::PodMembershipConflict)
    );
    Ok(())
}

#[tokio::test]
async fn public_debug_output_and_network_options_never_leak_protected_values() -> Result<(), Box<dyn std::error::Error>>
{
    use std::fmt::Write as _;

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"a","Image":"SENTINEL_LOCAL_IMAGE","ImageName":"SENTINEL_CONFIGURED_IMAGE","Config":{"Labels":{"SENTINEL_LABEL_KEY":"SENTINEL_LABEL_VALUE"},"Env":["SENTINEL_ENV_NAME=SENTINEL_ENV_VALUE"]},"HostConfig":{"CreateNetNS":true,"PortBindings":{"8080/tcp":[{"HostIp":"203.0.113.253","HostPort":"65000"}]},"DnsSearch":["SENTINEL_CONTAINER_DNS_SEARCH"],"DnsOptions":["SENTINEL_CONTAINER_DNS_OPTION"],"ExtraHosts":["SENTINEL_CONTAINER_HOST:203.0.113.252"]}}"#,
    )?;
    responses[10] = json(
        r#"{"Id":"pod-1","Name":"pod-one","CreateInfra":true,"InfraConfig":{"DNSSearch":["SENTINEL_POD_DNS_SEARCH"],"DNSOption":["SENTINEL_POD_DNS_OPTION"],"HostAdd":["SENTINEL_POD_HOST:203.0.113.251"],"Networks":["SENTINEL_POD_NETWORK"],"NetworkOptions":{"SENTINEL_NETWORK_OPTION_KEY":["SENTINEL_NETWORK_OPTION_VALUE"]}}}"#,
    )?;
    responses[11] = json(
        r#"{"id":"network-1","name":"app","labels":{"SENTINEL_NETWORK_LABEL":"SENTINEL_NETWORK_LABEL_VALUE"},"options":{"SENTINEL_OPTION_KEY":"SENTINEL_OPTION_VALUE"},"subnets":[{"subnet":"10.17.0.0/24"}]}"#,
    )?;
    responses[12] =
        json(r#"{"Name":"database-data","Labels":{"SENTINEL_VOLUME_LABEL":"SENTINEL_VOLUME_LABEL_VALUE"}}"#)?;
    responses[13] = json(
        r#"{"Id":"sha256:abc","RepoTags":["SENTINEL_IMAGE_ALIAS"],"Labels":{"SENTINEL_IMAGE_LABEL":"SENTINEL_IMAGE_LABEL_VALUE"},"Config":{"Env":["SENTINEL_IMAGE_ENV=SENTINEL_IMAGE_ENV_VALUE"]}}"#,
    )?;
    responses[14] = json(
        r#"{"ID":"secret-1","Spec":{"Name":"db-password","Labels":{"SENTINEL_SECRET_LABEL":"SENTINEL_SECRET_LABEL_VALUE"},"Driver":{"Name":"SENTINEL_SECRET_DRIVER","Options":{"SENTINEL_SECRET_OPTION":"SENTINEL_SECRET_OPTION_VALUE"}}}}"#,
    )?;
    let inventory = acquire_inventory(
        &RecordingTransport::new(responses),
        AcquisitionOptions::include_environment_values(),
    )
    .await?;
    let mut rendered = format!("{inventory:?}");
    for section in inventory.sections() {
        for observation in section.observations() {
            write!(rendered, "{:?}", observation.details())?;
        }
    }
    let direct = ObservationField::Observed(podman_lens::ObservedValue::new(
        "SENTINEL_DIRECT_OBSERVED_VALUE",
        ObservationOrigin::Configured,
    ));
    write!(rendered, "{direct:?}")?;
    for secret in [
        "SENTINEL_LABEL_VALUE",
        "SENTINEL_NETWORK_LABEL_VALUE",
        "SENTINEL_VOLUME_LABEL_VALUE",
        "SENTINEL_IMAGE_LABEL_VALUE",
        "SENTINEL_SECRET_LABEL_VALUE",
        "SENTINEL_OPTION_VALUE",
        "SENTINEL_ENV_VALUE",
        "SENTINEL_IMAGE_ENV_VALUE",
        "SENTINEL_CONFIGURED_IMAGE",
        "SENTINEL_LOCAL_IMAGE",
        "SENTINEL_IMAGE_ALIAS",
        "SENTINEL_SECRET_DRIVER",
        "SENTINEL_DIRECT_OBSERVED_VALUE",
        "SENTINEL_CONTAINER_DNS_SEARCH",
        "SENTINEL_CONTAINER_DNS_OPTION",
        "SENTINEL_CONTAINER_HOST",
        "SENTINEL_POD_DNS_SEARCH",
        "SENTINEL_POD_DNS_OPTION",
        "SENTINEL_POD_HOST",
        "SENTINEL_POD_NETWORK",
        "SENTINEL_NETWORK_OPTION_VALUE",
    ] {
        assert!(!rendered.contains(secret), "debug output leaked {secret}");
    }

    let ResourceDetails::Network(network) = inventory
        .section(ResourceKind::Network)
        .expect("networks")
        .observations()[0]
        .details()
    else {
        return Err("network fixture must have network details".into());
    };
    let options = network
        .options()
        .observed()
        .ok_or("network options must be observed")?
        .value();
    assert_eq!(options.keys().collect::<Vec<_>>(), ["SENTINEL_OPTION_KEY"]);
    assert_eq!(options.len(), 1);
    assert!(!format!("{options:?}").contains("SENTINEL_OPTION_KEY"));
    Ok(())
}

#[test]
fn pinned_inventory_fixture_manifest_covers_reviewed_5_4_and_6_1_boundaries() -> Result<(), Box<dyn std::error::Error>>
{
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/inventory");
    let manifest: InventoryFixtureManifest = serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.evidence_kind, "source-derived-minimal");
    assert!(
        !manifest.sanitization.is_empty(),
        "the fixture manifest must describe sanitization"
    );
    assert_eq!(manifest.fixtures.len(), 2);
    for fixture in manifest.fixtures {
        assert_eq!(fixture.release_tag, format!("v{}", fixture.engine_version));
        assert_eq!(fixture.engine_version, fixture.api_version);
        assert_eq!(fixture.commit.len(), 40);
        assert!(
            fixture
                .commit
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        );
        assert!(fixture.source_url.starts_with("https://docs.podman.io/en/v"));
        let artifact = fs::read(root.join(&fixture.artifact))?;
        assert_eq!(hex_digest(&Sha256::digest(&artifact)), fixture.sha256);
        let response: Value = serde_json::from_slice(&artifact)?;
        assert_eq!(
            response.get("engine_version").and_then(Value::as_str),
            Some(fixture.engine_version.as_str())
        );
        assert_eq!(
            response.get("api_version").and_then(Value::as_str),
            Some(fixture.api_version.as_str())
        );
        assert!(
            response
                .get("provenance")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
        );
        assert_eq!(
            response.get("responses").and_then(Value::as_array).map(Vec::len),
            Some(15)
        );
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // Ledger-positive fixture deliberately proves each public M7-B1 field together.
async fn container_core_mount_and_secret_observations_are_typed_and_redacted() -> Result<(), Box<dyn std::error::Error>>
{
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
          "Id":"container-a","Name":"a","Pod":"pod-1","Dependencies":["container-z"],
          "Config":{
            "Cmd":["serve","--safe"],"Entrypoint":["/usr/bin/example"],"User":"1000:1000",
            "WorkingDir":"/workspace","Hostname":"application",
            "Secrets":[
              {"ID":"secret-1","Name":"db-password","UID":1000,"GID":1001,"Mode":288}
            ]
          },
          "Mounts":[
            {"Type":"volume","Name":"database-data","Source":"/var/lib/containers/volumes/database-data/_data","Destination":"/var/lib/data","RW":false,"Options":["nodev"],"SubPath":"current"},
            {"Type":"bind","Source":"/srv/application","Destination":"/workspace","RW":true,"Propagation":"rprivate"}
          ]
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Container(container) = inventory
        .section(ResourceKind::Container)
        .expect("containers")
        .observations()[0]
        .details()
    else {
        return Err("container observation expected".into());
    };
    assert_eq!(
        container.command().observed().map(|value| value.value().arguments()),
        Some(["serve".to_owned(), "--safe".to_owned()].as_slice())
    );
    assert_eq!(
        container.command().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(
        container.entrypoint().observed().map(|value| value.value().arguments()),
        Some(["/usr/bin/example".to_owned()].as_slice())
    );
    assert_eq!(
        container
            .entrypoint()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(
        container.user().observed().map(|value| value.value().value()),
        Some("1000:1000")
    );
    assert_eq!(
        container.user().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(
        container
            .working_directory()
            .observed()
            .map(|value| value.value().value()),
        Some("/workspace")
    );
    assert_eq!(
        container
            .working_directory()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(
        container.hostname().observed().map(|value| value.value().value()),
        Some("application")
    );
    assert_eq!(
        container.hostname().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(
        container
            .pod_membership()
            .observed()
            .map(|value| value.value().field_path()),
        Some("$.Pod")
    );
    assert_eq!(
        container
            .pod_membership()
            .observed()
            .map(|value| value.value().reference()),
        Some("pod-1")
    );
    assert_eq!(
        container
            .pod_membership()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(
        container
            .native_dependencies()
            .observed()
            .map(|value| value.value().len()),
        Some(1)
    );
    assert_eq!(
        container
            .native_dependencies()
            .observed()
            .map(|value| value.value()[0].reference()),
        Some("container-z")
    );
    assert_eq!(
        container
            .native_dependencies()
            .observed()
            .map(|value| value.value()[0].field_path()),
        Some("$.Dependencies[0]")
    );
    assert_eq!(
        container
            .native_dependencies()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    let mounts = container.mounts().observed().ok_or("mounts must be observed")?.value();
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0].kind(), podman_lens::ContainerMountKind::NamedVolume);
    assert_eq!(
        mounts[0].source().observed().map(|value| value.value().value()),
        Some("database-data")
    );
    assert_eq!(
        mounts[0].source().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(
        mounts[0]
            .local_backing_path()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::LocalResolution)
    );
    assert_eq!(
        mounts[0]
            .local_backing_path()
            .observed()
            .map(|value| value.value().as_str()),
        Some("/var/lib/containers/volumes/database-data/_data")
    );
    assert_eq!(
        mounts[0].destination().observed().map(|value| value.value().as_str()),
        Some("/var/lib/data")
    );
    assert_eq!(
        mounts[0]
            .destination()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(mounts[0].writable().observed().map(|value| *value.value()), Some(false));
    assert_eq!(
        mounts[0].writable().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert_eq!(
        mounts[0].options().observed().map(|value| value.value().as_slice()),
        Some(["nodev".to_owned()].as_slice())
    );
    assert_eq!(
        mounts[0].options().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert_eq!(
        mounts[0].subpath().observed().map(|value| value.value().as_str()),
        Some("current")
    );
    assert_eq!(
        mounts[0].subpath().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(mounts[1].kind(), podman_lens::ContainerMountKind::Bind);
    assert_eq!(
        mounts[1].source().observed().map(|value| value.value().value()),
        Some("/srv/application")
    );
    assert_eq!(
        mounts[1].source().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::LocalResolution)
    );
    assert_eq!(
        mounts[1].source().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::LocalResolution)
    );
    assert_eq!(
        mounts[1].destination().observed().map(|value| value.value().as_str()),
        Some("/workspace")
    );
    assert_eq!(
        mounts[1]
            .destination()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(mounts[1].writable().observed().map(|value| *value.value()), Some(true));
    assert_eq!(
        mounts[1].writable().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert_eq!(
        mounts[1].propagation().observed().map(|value| value.value().as_str()),
        Some("rprivate")
    );
    assert_eq!(
        mounts[1]
            .propagation()
            .observed()
            .map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    let grants = container
        .secret_grants()
        .observed()
        .ok_or("grants must be observed")?
        .value();
    assert_eq!(grants.len(), 1);
    let grant = grants.first().ok_or("canonical secret grant expected")?;
    let reference = grant.reference().observed().ok_or("secret reference expected")?.value();
    assert_eq!(
        reference.id().map(podman_lens::NativeResourceReference::reference),
        Some("secret-1")
    );
    assert_eq!(
        reference.name().map(podman_lens::NativeResourceReference::reference),
        Some("db-password")
    );
    assert_eq!(grant.uid().observed().map(|value| *value.value()), Some(1000));
    assert_eq!(grant.gid().observed().map(|value| *value.value()), Some(1001));
    assert_eq!(grant.mode().observed().map(|value| *value.value()), Some(288));
    assert_eq!(
        grant.reference().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Configured)
    );
    assert_eq!(
        grant.uid().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert_eq!(
        grant.gid().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert_eq!(
        grant.mode().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    assert!(!format!("{container:?}").contains("db-password"));
    assert!(!format!("{container:?}").contains("/srv/application"));
    Ok(())
}

#[tokio::test]
async fn mount_selinux_relabel_is_typed_without_retaining_native_bind_values() -> Result<(), Box<dyn std::error::Error>>
{
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
          "Id":"container-a","Name":"a",
          "HostConfig":{"Binds":["/synthetic/fallback:/fallback:ro,z"]},
          "Mounts":[
            {"Type":"volume","Name":"data","Source":"/synthetic/volume-data","Destination":"/data","RW":false,"Mode":"ro,z,rprivate","Propagation":"rprivate"},
            {"Type":"bind","Source":"/synthetic/private","Destination":"/private","RW":true,"Mode":"rw,Z"},
            {"Type":"bind","Source":"/synthetic/fallback","Destination":"/fallback","RW":false}
          ]
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("container section")?
        .observations()[0];
    let ResourceDetails::Container(container) = observation.details() else {
        return Err("container observation expected".into());
    };
    let mounts = container.mounts().observed().ok_or("mounts")?.value();
    assert_eq!(
        mounts[0].selinux_relabel().observed().map(|value| *value.value()),
        Some(podman_lens::ContainerMountSelinuxRelabel::Shared)
    );
    assert_eq!(
        mounts[1].selinux_relabel().observed().map(|value| *value.value()),
        Some(podman_lens::ContainerMountSelinuxRelabel::Private)
    );
    assert_eq!(
        mounts[2].selinux_relabel().observed().map(|value| *value.value()),
        Some(podman_lens::ContainerMountSelinuxRelabel::Shared)
    );
    assert!(mounts.iter().all(|mount| {
        mount
            .selinux_relabel()
            .observed()
            .map(podman_lens::ObservedValue::origin)
            == Some(ObservationOrigin::Configured)
    }));
    assert!(
        !observation
            .unknown_fields()
            .iter()
            .any(|field| field.path().ends_with(".Mode"))
    );
    let debug = format!("{observation:?}");
    for private_value in [
        "/synthetic/volume-data",
        "/synthetic/private",
        "/synthetic/fallback",
        "/data",
        "/private",
        "/fallback",
    ] {
        assert!(!debug.contains(private_value));
    }
    Ok(())
}

#[tokio::test]
async fn conflicting_or_malformed_selinux_relabel_evidence_fails_the_mount_family_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (
            r#"{"Id":"container-a","Name":"a","Mounts":[{"Type":"bind","Source":"/source","Destination":"/target","Mode":false}]}"#,
            "$.Mounts[0].Mode",
        ),
        (
            r#"{"Id":"container-a","Name":"a","Mounts":[{"Type":"bind","Source":"/source","Destination":"/target","Mode":"z,Z"}]}"#,
            "$.Mounts[0].Mode",
        ),
        (
            r#"{"Id":"container-a","Name":"a","HostConfig":{"Binds":["/source:/target:Z"]},"Mounts":[{"Type":"bind","Source":"/source","Destination":"/target","Mode":"z"}]}"#,
            "$.Mounts[0].Mode",
        ),
    ];
    for (body, expected_path) in cases {
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(body)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory
            .section(ResourceKind::Container)
            .ok_or("container section")?
            .observations()[0];
        let ResourceDetails::Container(container) = observation.details() else {
            return Err("container observation expected".into());
        };
        assert!(matches!(container.mounts(), ObservationField::Malformed));
        assert!(observation.findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some(expected_path)
        }));
    }
    Ok(())
}

#[tokio::test]
async fn malformed_secret_aliases_and_unsupported_mounts_remain_non_deployable_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
          "Id":"container-a","Name":"a",
          "Config":{"Secrets":[{"ID":false,"Name":"db-password","Env":"DATABASE_PASSWORD"}]},
          "Mounts":[{"Type":"tmpfs","Destination":"/run/cache"}]
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let container = &inventory
        .section(ResourceKind::Container)
        .ok_or("container section must be present")?
        .observations()[0];
    let ResourceDetails::Container(details) = container.details() else {
        return Err("fixture must remain a container observation".into());
    };
    assert!(matches!(details.secret_grants(), ObservationField::Malformed));
    assert!(matches!(details.mounts(), ObservationField::Malformed));
    assert!(
        container
            .findings()
            .iter()
            .any(|finding| finding.field_path() == Some("$.Config.Secrets[0].ID"))
    );
    assert!(
        container
            .findings()
            .iter()
            .any(|finding| finding.code() == DiagnosticCode::NativeFieldUnsupported
                && finding.field_path() == Some("$.Mounts[0].Type"))
    );
    assert!(
        container
            .unknown_fields()
            .iter()
            .any(|field| field.path() == "$.Mounts[0]")
    );
    assert!(!format!("{container:?}").contains("DATABASE_PASSWORD"));
    assert!(!format!("{container:?}").contains("db-password"));
    Ok(())
}

#[tokio::test]
async fn canonical_direct_secret_metadata_preserves_effective_zero_and_configured_aliases()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
          "Id":"container-a","Name":"a",
          "Config":{"Secrets":[{"ID":"secret-1","Name":"db-password","UID":0,"GID":1001,"Mode":288}]}
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let container = &inventory
        .section(ResourceKind::Container)
        .ok_or("container section must be present")?
        .observations()[0];
    let ResourceDetails::Container(details) = container.details() else {
        return Err("fixture must remain a container observation".into());
    };
    let grants = details
        .secret_grants()
        .observed()
        .ok_or("canonical direct secret grant must be observed")?;
    assert_eq!(grants.origin(), ObservationOrigin::Effective);
    let grant = grants.value().first().ok_or("one grant expected")?;
    assert_eq!(
        grant
            .reference()
            .observed()
            .and_then(|value| value.value().id())
            .map(podman_lens::NativeResourceReference::reference),
        Some("secret-1")
    );
    assert_eq!(
        grant
            .reference()
            .observed()
            .and_then(|value| value.value().name())
            .map(podman_lens::NativeResourceReference::reference),
        Some("db-password")
    );
    assert_eq!(grant.uid().observed().map(|value| *value.value()), Some(0));
    assert_eq!(grant.gid().observed().map(|value| *value.value()), Some(1001));
    assert_eq!(grant.mode().observed().map(|value| *value.value()), Some(288));
    assert_eq!(
        grant.uid().observed().map(podman_lens::ObservedValue::origin),
        Some(ObservationOrigin::Effective)
    );
    Ok(())
}

#[tokio::test]
async fn malformed_direct_secret_effective_metadata_invalidates_the_grant_family()
-> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (r#"{"ID":"secret-1","UID":false}"#, "$.Config.Secrets[0].UID"),
        (r#"{"ID":"secret-1","GID":false}"#, "$.Config.Secrets[0].GID"),
        (r#"{"ID":"secret-1","Mode":false}"#, "$.Config.Secrets[0].Mode"),
    ];
    for (secret, malformed_path) in cases {
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(format!(
            r#"{{"Id":"container-a","Name":"a","Config":{{"Secrets":[{secret}]}}}}"#
        ))?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let container = &inventory
            .section(ResourceKind::Container)
            .ok_or("container section must be present")?
            .observations()[0];
        let ResourceDetails::Container(details) = container.details() else {
            return Err("fixture must remain a container observation".into());
        };
        assert!(matches!(details.secret_grants(), ObservationField::Malformed));
        assert!(container.findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some(malformed_path)
        }));
    }
    Ok(())
}

#[tokio::test]
async fn noncanonical_secret_delivery_members_are_bounded_unmodelled_metadata() -> Result<(), Box<dyn std::error::Error>>
{
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
          "Id":"container-a","Name":"a",
          "Config":{"Secrets":[{"ID":"secret-1","Name":"db-password","File":{"Name":"DISTINCTIVE_FILE_TARGET"},"Env":"DISTINCTIVE_ENV_TARGET"}]}
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let container = &inventory
        .section(ResourceKind::Container)
        .ok_or("container section must be present")?
        .observations()[0];
    assert!(
        container
            .unknown_fields()
            .iter()
            .any(|field| field.path() == "$.Config.Secrets[0].File")
    );
    assert!(
        container
            .unknown_fields()
            .iter()
            .any(|field| field.path() == "$.Config.Secrets[0].Env")
    );
    assert!(
        container
            .findings()
            .iter()
            .filter(|finding| finding.code() == DiagnosticCode::NativeFieldUnsupported)
            .any(|finding| finding.field_path() == Some("$.Config.Secrets[0].File"))
    );
    assert!(!format!("{container:?}").contains("DISTINCTIVE_FILE_TARGET"));
    assert!(!format!("{container:?}").contains("DISTINCTIVE_ENV_TARGET"));
    Ok(())
}

#[tokio::test]
async fn malformed_mount_destination_or_local_backing_path_invalidates_the_complete_mount_family()
-> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (
            r#"[{"Type":"volume","Name":"database-data","Source":false,"Destination":"/var/lib/data"}]"#,
            "$.Mounts[0].Source",
        ),
        (
            r#"[{"Type":"volume","Name":"database-data","Destination":false}]"#,
            "$.Mounts[0].Destination",
        ),
        (
            r#"[{"Type":"volume","Name":"database-data","Destination":"/var/lib/data"},{"Type":"volume","Name":"database-data","Source":false,"Destination":"/var/lib/other"}]"#,
            "$.Mounts[1].Source",
        ),
    ];
    for (mounts, malformed_path) in cases {
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(format!(r#"{{"Id":"container-a","Name":"a","Mounts":{mounts}}}"#))?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let container = &inventory
            .section(ResourceKind::Container)
            .ok_or("container section must be present")?
            .observations()[0];
        let ResourceDetails::Container(details) = container.details() else {
            return Err("fixture must remain a container observation".into());
        };
        assert!(matches!(details.mounts(), ObservationField::Malformed));
        assert!(
            container
                .findings()
                .iter()
                .any(|finding| finding.field_path() == Some(malformed_path))
        );
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One integration assertion keeps the redaction and provenance evidence together.
async fn container_restart_health_and_logging_are_typed_effective_observations()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
        "Id":"container-a","Name":"a",
        "Config":{
            "Healthcheck":{"Test":["CMD-SHELL","SENTINEL_NORMAL_HEALTH"],"Interval":1,"Timeout":2,"Retries":3,"StartPeriod":4},
            "HealthcheckOnFailureAction":"restart",
            "StartupHealthCheck":{"Test":["CMD","SENTINEL_STARTUP_HEALTH"],"Interval":5,"Timeout":6,"Retries":7,"StartPeriod":8,"Successes":9}
        },
        "HostConfig":{
            "RestartPolicy":{"Name":"on-failure","MaximumRetryCount":10},
            "LogConfig":{"Type":"k8s-file","Size":"10m"}
        }
    }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let ResourceDetails::Container(container) = inventory
        .section(ResourceKind::Container)
        .ok_or("container section must be present")?
        .observations()[0]
        .details()
    else {
        return Err("fixture must decode as a container observation".into());
    };

    let restart = container
        .restart_policy()
        .observed()
        .ok_or("restart policy must be observed")?;
    assert_eq!(restart.origin(), ObservationOrigin::Effective);
    assert!(matches!(
        restart.value().name(),
        ObservationField::Observed(value)
            if value.value() == &podman_lens::NativeRestartPolicyName::OnFailure
                && value.origin() == ObservationOrigin::Effective
    ));
    assert_eq!(
        restart
            .value()
            .maximum_retry_count()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((10, ObservationOrigin::Effective))
    );

    let health = container
        .health_check()
        .observed()
        .ok_or("health check must be observed")?;
    assert_eq!(health.origin(), ObservationOrigin::Effective);
    assert_eq!(
        health
            .value()
            .interval()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((1, ObservationOrigin::Effective))
    );
    assert_eq!(
        health
            .value()
            .retries()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((3, ObservationOrigin::Effective))
    );
    assert_eq!(
        health
            .value()
            .start_period()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((4, ObservationOrigin::Effective))
    );
    let ObservationField::Observed(command) = health.value().command() else {
        return Err("normal health command must be observed".into());
    };
    let podman_lens::NativeHealthCommand::Shell(command) = command.value() else {
        return Err("normal health command must retain shell syntax".into());
    };
    assert_eq!(command.argument_count(), 1);
    assert_eq!(command.expose(<[String]>::to_vec), ["SENTINEL_NORMAL_HEALTH"]);
    assert_eq!(
        container
            .health_failure_action()
            .observed()
            .map(|value| (value.value(), value.origin())),
        Some((
            &podman_lens::NativeHealthFailureAction::Restart,
            ObservationOrigin::Effective
        ))
    );

    let startup = container
        .startup_health_check()
        .observed()
        .ok_or("startup health check must be observed")?;
    assert_eq!(startup.origin(), ObservationOrigin::Effective);
    assert_eq!(
        startup
            .value()
            .retries()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((7, ObservationOrigin::Effective))
    );
    assert_eq!(
        startup
            .value()
            .start_period()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((8, ObservationOrigin::Effective))
    );
    assert_eq!(
        startup
            .value()
            .successes()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((9, ObservationOrigin::Effective))
    );
    let ObservationField::Observed(command) = startup.value().command() else {
        return Err("startup health command must be observed".into());
    };
    let podman_lens::NativeHealthCommand::Exec(command) = command.value() else {
        return Err("startup health command must retain exec syntax".into());
    };
    assert_eq!(command.expose(<[String]>::to_vec), ["SENTINEL_STARTUP_HEALTH"]);

    let logging = container.logging().observed().ok_or("logging must be observed")?;
    assert_eq!(logging.origin(), ObservationOrigin::Effective);
    assert!(matches!(
        logging.value().driver(),
        ObservationField::Observed(value)
            if value.value() == &podman_lens::NativeLogDriver::K8sFile
                && value.origin() == ObservationOrigin::Effective
    ));
    assert_eq!(
        logging
            .value()
            .size()
            .observed()
            .map(|value| (value.value().as_str(), value.origin())),
        Some(("10m", ObservationOrigin::Effective))
    );
    let debug = format!("{container:?}");
    let snapshot = serde_json::to_string(&podman_lens::snapshot::v1::inventory(&inventory))?;
    for sentinel in ["SENTINEL_NORMAL_HEALTH", "SENTINEL_STARTUP_HEALTH"] {
        assert!(!debug.contains(sentinel));
        assert!(!snapshot.contains(sentinel));
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One table keeps every ledger-linked malformed B3a field auditable.
async fn container_b3_malformed_counts_and_commands_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    for (startup, test) in [
        (false, serde_json::json!([])),
        (false, serde_json::json!(["CMD"])),
        (false, serde_json::json!(["CMD-SHELL"])),
        (false, serde_json::json!(["NONE", "extra"])),
        (false, serde_json::json!(["CMD", false])),
        (true, serde_json::json!([])),
        (true, serde_json::json!(["CMD"])),
        (true, serde_json::json!(["CMD-SHELL"])),
        (true, serde_json::json!(["NONE", "extra"])),
        (true, serde_json::json!(["CMD", false])),
    ] {
        let field = if startup { "StartupHealthCheck" } else { "Healthcheck" };
        let mut body = serde_json::json!({
            "Id":"container-a", "Name":"a",
            "Config":{"Healthcheck":{"Test":["CMD","ok"]}, "StartupHealthCheck":{"Test":["CMD","ok"]}}
        });
        body["Config"][field]["Test"] = test.clone();
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(serde_json::to_vec(&body)?)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory
            .section(ResourceKind::Container)
            .ok_or("containers")?
            .observations()[0];
        let ResourceDetails::Container(container) = observation.details() else {
            return Err("fixture must remain a container observation".into());
        };
        let command = if startup {
            container
                .startup_health_check()
                .observed()
                .ok_or("startup health check")?
                .value()
                .command()
        } else {
            container
                .health_check()
                .observed()
                .ok_or("health check")?
                .value()
                .command()
        };
        assert!(matches!(command, ObservationField::Malformed), "{field}: {test}");
        let expected_path = format!("$.Config.{field}.Test");
        assert!(observation.header().findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some(expected_path.as_str())
        }));
    }
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"a","Config":{"Healthcheck":{"Retries":-1},"StartupHealthCheck":{"Retries":-1,"Successes":-1}},"HostConfig":{"RestartPolicy":{"MaximumRetryCount":-1}}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0];
    let ResourceDetails::Container(container) = observation.details() else {
        return Err("fixture must remain a container observation".into());
    };
    assert!(matches!(
        container
            .restart_policy()
            .observed()
            .ok_or("restart policy")?
            .value()
            .maximum_retry_count(),
        ObservationField::Malformed
    ));
    assert!(matches!(
        container
            .health_check()
            .observed()
            .ok_or("health check")?
            .value()
            .retries(),
        ObservationField::Malformed
    ));
    let startup = container
        .startup_health_check()
        .observed()
        .ok_or("startup health check")?
        .value();
    assert!(matches!(startup.retries(), ObservationField::Malformed));
    assert!(matches!(startup.successes(), ObservationField::Malformed));
    for path in [
        "$.HostConfig.RestartPolicy.MaximumRetryCount",
        "$.Config.Healthcheck.Retries",
        "$.Config.StartupHealthCheck.Retries",
        "$.Config.StartupHealthCheck.Successes",
    ] {
        assert!(observation.header().findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some(path)
        }));
    }
    for (body, path) in [
        (
            r#"{"Id":"container-a","Name":"a","HostConfig":{"RestartPolicy":false}}"#,
            "$.HostConfig.RestartPolicy",
        ),
        (
            r#"{"Id":"container-a","Name":"a","HostConfig":{"RestartPolicy":{"Name":false}}}"#,
            "$.HostConfig.RestartPolicy.Name",
        ),
        (
            r#"{"Id":"container-a","Name":"a","Config":{"Healthcheck":false}}"#,
            "$.Config.Healthcheck",
        ),
        (
            r#"{"Id":"container-a","Name":"a","Config":{"Healthcheck":{"Interval":false}}}"#,
            "$.Config.Healthcheck.Interval",
        ),
        (
            r#"{"Id":"container-a","Name":"a","Config":{"Healthcheck":{"Timeout":false}}}"#,
            "$.Config.Healthcheck.Timeout",
        ),
        (
            r#"{"Id":"container-a","Name":"a","Config":{"Healthcheck":{"StartPeriod":false}}}"#,
            "$.Config.Healthcheck.StartPeriod",
        ),
        (
            r#"{"Id":"container-a","Name":"a","Config":{"HealthcheckOnFailureAction":false}}"#,
            "$.Config.HealthcheckOnFailureAction",
        ),
        (
            r#"{"Id":"container-a","Name":"a","Config":{"StartupHealthCheck":false}}"#,
            "$.Config.StartupHealthCheck",
        ),
        (
            r#"{"Id":"container-a","Name":"a","Config":{"StartupHealthCheck":{"Interval":false}}}"#,
            "$.Config.StartupHealthCheck.Interval",
        ),
        (
            r#"{"Id":"container-a","Name":"a","Config":{"StartupHealthCheck":{"Timeout":false}}}"#,
            "$.Config.StartupHealthCheck.Timeout",
        ),
        (
            r#"{"Id":"container-a","Name":"a","Config":{"StartupHealthCheck":{"StartPeriod":false}}}"#,
            "$.Config.StartupHealthCheck.StartPeriod",
        ),
        (
            r#"{"Id":"container-a","Name":"a","HostConfig":{"LogConfig":false}}"#,
            "$.HostConfig.LogConfig",
        ),
        (
            r#"{"Id":"container-a","Name":"a","HostConfig":{"LogConfig":{"Type":false}}}"#,
            "$.HostConfig.LogConfig.Type",
        ),
        (
            r#"{"Id":"container-a","Name":"a","HostConfig":{"LogConfig":{"Size":false}}}"#,
            "$.HostConfig.LogConfig.Size",
        ),
    ] {
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(body)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory
            .section(ResourceKind::Container)
            .ok_or("containers")?
            .observations()[0];
        let ResourceDetails::Container(container) = observation.details() else {
            return Err("fixture must remain container observation".into());
        };
        let malformed = match path {
            "$.HostConfig.RestartPolicy" => matches!(container.restart_policy(), ObservationField::Malformed),
            "$.HostConfig.RestartPolicy.Name" => container
                .restart_policy()
                .observed()
                .is_some_and(|restart| matches!(restart.value().name(), ObservationField::Malformed)),
            "$.Config.Healthcheck" => matches!(container.health_check(), ObservationField::Malformed),
            "$.Config.Healthcheck.Interval" => container
                .health_check()
                .observed()
                .is_some_and(|health| matches!(health.value().interval(), ObservationField::Malformed)),
            "$.Config.Healthcheck.Timeout" => container
                .health_check()
                .observed()
                .is_some_and(|health| matches!(health.value().timeout(), ObservationField::Malformed)),
            "$.Config.Healthcheck.StartPeriod" => container
                .health_check()
                .observed()
                .is_some_and(|health| matches!(health.value().start_period(), ObservationField::Malformed)),
            "$.Config.HealthcheckOnFailureAction" => {
                matches!(container.health_failure_action(), ObservationField::Malformed)
            }
            "$.Config.StartupHealthCheck" => {
                matches!(container.startup_health_check(), ObservationField::Malformed)
            }
            "$.Config.StartupHealthCheck.Interval" => container
                .startup_health_check()
                .observed()
                .is_some_and(|health| matches!(health.value().interval(), ObservationField::Malformed)),
            "$.Config.StartupHealthCheck.Timeout" => container
                .startup_health_check()
                .observed()
                .is_some_and(|health| matches!(health.value().timeout(), ObservationField::Malformed)),
            "$.Config.StartupHealthCheck.StartPeriod" => container
                .startup_health_check()
                .observed()
                .is_some_and(|health| matches!(health.value().start_period(), ObservationField::Malformed)),
            "$.HostConfig.LogConfig" => matches!(container.logging(), ObservationField::Malformed),
            "$.HostConfig.LogConfig.Type" => container
                .logging()
                .observed()
                .is_some_and(|logging| matches!(logging.value().driver(), ObservationField::Malformed)),
            "$.HostConfig.LogConfig.Size" => container
                .logging()
                .observed()
                .is_some_and(|logging| matches!(logging.value().size(), ObservationField::Malformed)),
            _ => false,
        };
        assert!(malformed, "{path} must be field-local malformed");
        assert!(observation.header().findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some(path)
        }));
    }
    Ok(())
}

#[tokio::test]
async fn container_b3_unknown_enums_are_bounded_unmodelled_metadata() -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"a","Config":{"Healthcheck":{"Test":["FUTURE_NORMAL","value"]},"HealthcheckOnFailureAction":"future-action","StartupHealthCheck":{"Test":["FUTURE_STARTUP","value"]}},"HostConfig":{"RestartPolicy":{"Name":"future-policy"},"LogConfig":{"Type":"future-driver"}}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0];
    let ResourceDetails::Container(container) = observation.details() else {
        return Err("fixture must remain a container observation".into());
    };
    assert!(matches!(
        container
            .restart_policy()
            .observed()
            .ok_or("restart policy")?
            .value()
            .name(),
        ObservationField::Unmodelled(podman_lens::UnmodelledFieldId::ContainerHostConfig)
    ));
    assert!(matches!(
        container
            .health_check()
            .observed()
            .ok_or("health check")?
            .value()
            .command(),
        ObservationField::Unmodelled(podman_lens::UnmodelledFieldId::ContainerConfig)
    ));
    assert!(matches!(
        container.health_failure_action(),
        ObservationField::Unmodelled(podman_lens::UnmodelledFieldId::ContainerConfig)
    ));
    assert!(matches!(
        container
            .startup_health_check()
            .observed()
            .ok_or("startup health check")?
            .value()
            .command(),
        ObservationField::Unmodelled(podman_lens::UnmodelledFieldId::ContainerConfig)
    ));
    assert!(matches!(
        container.logging().observed().ok_or("logging")?.value().driver(),
        ObservationField::Unmodelled(podman_lens::UnmodelledFieldId::ContainerHostConfig)
    ));
    for path in [
        "$.HostConfig.RestartPolicy.Name",
        "$.Config.Healthcheck.Test",
        "$.Config.HealthcheckOnFailureAction",
        "$.Config.StartupHealthCheck.Test",
        "$.HostConfig.LogConfig.Type",
    ] {
        assert!(
            observation
                .header()
                .unmodelled_fields()
                .iter()
                .any(|field| field.path() == path)
        );
        assert!(observation.header().findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::NativeFieldUnsupported && finding.field_path() == Some(path)
        }));
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // One native inspect assertion keeps order, sentinels, and provenance auditable.
async fn container_security_namespaces_and_resources_are_typed_effective_observations()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
        "Id":"container-a","Name":"a","Pod":"pod-a",
        "HostConfig":{
            "Privileged":true,
            "CapAdd":["CAP_NET_ADMIN","CAP_NET_ADMIN","CAP_NET_RAW"],
            "CapDrop":["CAP_MKNOD"],
            "SecurityOpt":["label=DISTINCTIVE_SECURITY_OPTION","no-new-privileges"],
            "ReadonlyRootfs":false,
            "PidMode":"private",
            "IpcMode":"shareable",
            "UTSMode":"host",
            "CgroupMode":"private",
            "CpuShares":0,
            "CpuPeriod":0,
            "CpuQuota":-1,
            "Memory":0,
            "PidsLimit":-1,
            "Ulimits":[
                {"Name":"nofile","Soft":0,"Hard":-1},
                {"Name":"nproc","Soft":-1,"Hard":-1}
            ]
        }
    }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0];
    let ResourceDetails::Container(container) = observation.details() else {
        return Err("fixture must remain a container observation".into());
    };

    let security = container.security().observed().ok_or("security")?;
    assert_eq!(security.origin(), ObservationOrigin::Effective);
    assert_eq!(
        security
            .value()
            .privileged()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((true, ObservationOrigin::Effective))
    );
    let cap_add = security.value().cap_add().observed().ok_or("cap add")?;
    assert_eq!(cap_add.origin(), ObservationOrigin::Effective);
    assert_eq!(
        cap_add
            .value()
            .iter()
            .map(podman_lens::NativeCapability::as_str)
            .collect::<Vec<_>>(),
        ["CAP_NET_ADMIN", "CAP_NET_ADMIN", "CAP_NET_RAW"]
    );
    assert_eq!(
        security
            .value()
            .cap_drop()
            .observed()
            .ok_or("cap drop")?
            .value()
            .iter()
            .map(podman_lens::NativeCapability::as_str)
            .collect::<Vec<_>>(),
        ["CAP_MKNOD"]
    );
    assert_eq!(
        security
            .value()
            .security_options()
            .observed()
            .map(|value| (value.value().len(), value.origin())),
        Some((2, ObservationOrigin::Effective))
    );
    assert_eq!(
        security
            .value()
            .read_only_root_filesystem()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((false, ObservationOrigin::Effective))
    );

    let namespaces = container.namespaces().observed().ok_or("namespaces")?;
    assert_eq!(namespaces.origin(), ObservationOrigin::Effective);
    assert!(matches!(
        namespaces.value().pid(),
        ObservationField::Observed(value)
            if value.value() == &podman_lens::NativeNamespaceMode::Private
                && value.origin() == ObservationOrigin::Effective
    ));
    assert!(matches!(
        namespaces.value().ipc(),
        ObservationField::Observed(value)
            if value.value() == &podman_lens::NativeIpcNamespaceMode::Shareable
                && value.origin() == ObservationOrigin::Effective
    ));
    assert!(matches!(
        namespaces.value().uts(),
        ObservationField::Observed(value)
            if value.value() == &podman_lens::NativeNamespaceMode::Host
                && value.origin() == ObservationOrigin::Effective
    ));
    assert!(matches!(
        namespaces.value().cgroup(),
        ObservationField::Observed(value)
            if value.value() == &podman_lens::NativeNamespaceMode::Private
                && value.origin() == ObservationOrigin::Effective
    ));

    let resources = container.resource_controls().observed().ok_or("resources")?;
    assert_eq!(resources.origin(), ObservationOrigin::Effective);
    assert_eq!(
        resources
            .value()
            .cpu_shares()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((0, ObservationOrigin::Effective))
    );
    assert_eq!(
        resources
            .value()
            .cpu_period()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((0, ObservationOrigin::Effective))
    );
    assert_eq!(
        resources
            .value()
            .cpu_quota()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((-1, ObservationOrigin::Effective))
    );
    assert_eq!(
        resources
            .value()
            .memory()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((0, ObservationOrigin::Effective))
    );
    assert_eq!(
        resources
            .value()
            .pids_limit()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((-1, ObservationOrigin::Effective))
    );
    let ulimits = resources.value().ulimits().observed().ok_or("ulimits")?;
    assert_eq!(ulimits.origin(), ObservationOrigin::Effective);
    assert_eq!(ulimits.value().len(), 2);
    assert_eq!(
        ulimits.value()[0]
            .name()
            .observed()
            .map(|value| (value.value().as_str(), value.origin())),
        Some(("nofile", ObservationOrigin::Effective))
    );
    assert_eq!(
        ulimits.value()[0]
            .soft()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((0, ObservationOrigin::Effective))
    );
    assert_eq!(
        ulimits.value()[0]
            .hard()
            .observed()
            .map(|value| (*value.value(), value.origin())),
        Some((-1, ObservationOrigin::Effective))
    );
    assert_eq!(
        ulimits.value()[1].name().observed().map(|value| value.value().as_str()),
        Some("nproc")
    );
    let debug = format!("{container:?}");
    let snapshot = serde_json::to_string(&podman_lens::snapshot::v1::inventory(&inventory))?;
    assert!(!debug.contains("DISTINCTIVE_SECURITY_OPTION"));
    assert!(!snapshot.contains("DISTINCTIVE_SECURITY_OPTION"));
    Ok(())
}

#[tokio::test]
async fn container_empty_pid_ipc_uts_modes_observe_private_defaults() -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"a","HostConfig":{"PidMode":"","IpcMode":"","UTSMode":"","CgroupMode":"private"}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0];
    let ResourceDetails::Container(container) = observation.details() else {
        return Err("fixture must remain a container observation".into());
    };
    let namespaces = container.namespaces().observed().ok_or("namespaces")?.value();

    assert!(matches!(
        namespaces.pid(),
        ObservationField::Observed(value)
            if value.value() == &podman_lens::NativeNamespaceMode::Private
    ));
    assert!(matches!(
        namespaces.ipc(),
        ObservationField::Observed(value)
            if value.value() == &podman_lens::NativeIpcNamespaceMode::Private
    ));
    assert!(matches!(
        namespaces.uts(),
        ObservationField::Observed(value)
            if value.value() == &podman_lens::NativeNamespaceMode::Private
    ));
    assert!(namespaces.cgroup().observed().is_some());

    Ok(())
}
#[tokio::test]
async fn container_b3b_unknown_capabilities_and_namespace_modes_are_unmodelled()
-> Result<(), Box<dyn std::error::Error>> {
    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{"Id":"container-a","Name":"a","HostConfig":{"CapAdd":["CAP_NET_ADMIN","NET_RAW"],"CapDrop":["CAP_FUTURE_DROP"],"PidMode":"container:future","IpcMode":"container:future","UTSMode":"ns:/future","CgroupMode":"future"}}"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let observation = &inventory
        .section(ResourceKind::Container)
        .ok_or("containers")?
        .observations()[0];
    let ResourceDetails::Container(container) = observation.details() else {
        return Err("fixture must remain a container observation".into());
    };
    let security = container.security().observed().ok_or("security")?.value();
    assert!(matches!(
        security.cap_add(),
        ObservationField::Unmodelled(podman_lens::UnmodelledFieldId::ContainerHostConfig)
    ));
    assert!(matches!(
        security.cap_drop(),
        ObservationField::Unmodelled(podman_lens::UnmodelledFieldId::ContainerHostConfig)
    ));
    let namespaces = container.namespaces().observed().ok_or("namespaces")?.value();
    for field in [namespaces.pid(), namespaces.uts(), namespaces.cgroup()] {
        assert!(matches!(
            field,
            ObservationField::Unmodelled(podman_lens::UnmodelledFieldId::ContainerHostConfig)
        ));
    }
    assert!(matches!(
        namespaces.ipc(),
        ObservationField::Unmodelled(podman_lens::UnmodelledFieldId::ContainerHostConfig)
    ));
    for path in [
        "$.HostConfig.CapAdd[1]",
        "$.HostConfig.PidMode",
        "$.HostConfig.CapDrop[0]",
        "$.HostConfig.IpcMode",
        "$.HostConfig.UTSMode",
        "$.HostConfig.CgroupMode",
    ] {
        assert!(
            observation
                .header()
                .unmodelled_fields()
                .iter()
                .any(|field| field.path() == path)
        );
        assert!(observation.header().findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::NativeFieldUnsupported && finding.field_path() == Some(path)
        }));
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // The table covers every malformed scalar and ulimit collection boundary.
async fn container_b3b_malformed_fields_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        ("Privileged", serde_json::json!("true"), "$.HostConfig.Privileged"),
        ("CapAdd", serde_json::json!(false), "$.HostConfig.CapAdd"),
        ("CapDrop", serde_json::json!([false]), "$.HostConfig.CapDrop"),
        ("SecurityOpt", serde_json::json!([false]), "$.HostConfig.SecurityOpt"),
        (
            "ReadonlyRootfs",
            serde_json::json!("false"),
            "$.HostConfig.ReadonlyRootfs",
        ),
        ("PidMode", serde_json::json!(false), "$.HostConfig.PidMode"),
        ("IpcMode", serde_json::json!(false), "$.HostConfig.IpcMode"),
        ("UTSMode", serde_json::json!(false), "$.HostConfig.UTSMode"),
        ("CgroupMode", serde_json::json!(false), "$.HostConfig.CgroupMode"),
        ("CgroupMode", serde_json::json!(""), "$.HostConfig.CgroupMode"),
        ("CpuShares", serde_json::json!(-1), "$.HostConfig.CpuShares"),
        ("CpuPeriod", serde_json::json!(-1), "$.HostConfig.CpuPeriod"),
        ("CpuQuota", serde_json::json!(false), "$.HostConfig.CpuQuota"),
        ("Memory", serde_json::json!(false), "$.HostConfig.Memory"),
        ("PidsLimit", serde_json::json!(false), "$.HostConfig.PidsLimit"),
        ("Ulimits", serde_json::json!(false), "$.HostConfig.Ulimits"),
    ];
    for (field, value, path) in cases {
        let mut body = serde_json::json!({"Id":"container-a", "Name":"a", "HostConfig":{}});
        body["HostConfig"][field] = value;
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(serde_json::to_vec(&body)?)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory
            .section(ResourceKind::Container)
            .ok_or("containers")?
            .observations()[0];
        let ResourceDetails::Container(container) = observation.details() else {
            return Err("fixture must remain a container observation".into());
        };
        let malformed = match field {
            "Privileged" => container
                .security()
                .observed()
                .is_some_and(|value| value.value().privileged().is_malformed()),
            "CapAdd" => container
                .security()
                .observed()
                .is_some_and(|value| value.value().cap_add().is_malformed()),
            "CapDrop" => container
                .security()
                .observed()
                .is_some_and(|value| value.value().cap_drop().is_malformed()),
            "SecurityOpt" => container
                .security()
                .observed()
                .is_some_and(|value| value.value().security_options().is_malformed()),
            "ReadonlyRootfs" => container
                .security()
                .observed()
                .is_some_and(|value| value.value().read_only_root_filesystem().is_malformed()),
            "PidMode" => container
                .namespaces()
                .observed()
                .is_some_and(|value| value.value().pid().is_malformed()),
            "IpcMode" => container
                .namespaces()
                .observed()
                .is_some_and(|value| value.value().ipc().is_malformed()),
            "UTSMode" => container
                .namespaces()
                .observed()
                .is_some_and(|value| value.value().uts().is_malformed()),
            "CgroupMode" => container
                .namespaces()
                .observed()
                .is_some_and(|value| value.value().cgroup().is_malformed()),
            "CpuShares" => container
                .resource_controls()
                .observed()
                .is_some_and(|value| value.value().cpu_shares().is_malformed()),
            "CpuPeriod" => container
                .resource_controls()
                .observed()
                .is_some_and(|value| value.value().cpu_period().is_malformed()),
            "CpuQuota" => container
                .resource_controls()
                .observed()
                .is_some_and(|value| value.value().cpu_quota().is_malformed()),
            "Memory" => container
                .resource_controls()
                .observed()
                .is_some_and(|value| value.value().memory().is_malformed()),
            "PidsLimit" => container
                .resource_controls()
                .observed()
                .is_some_and(|value| value.value().pids_limit().is_malformed()),
            "Ulimits" => container
                .resource_controls()
                .observed()
                .is_some_and(|value| value.value().ulimits().is_malformed()),
            _ => false,
        };
        assert!(malformed, "{path} must be malformed");
        assert!(observation.header().findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some(path)
        }));
    }

    for (ulimits, path) in [
        (serde_json::json!([false]), "$.HostConfig.Ulimits"),
        (
            serde_json::json!([{"Name":false,"Soft":0,"Hard":0}]),
            "$.HostConfig.Ulimits[0].Name",
        ),
        (
            serde_json::json!([{"Name":"nofile","Soft":false,"Hard":0}]),
            "$.HostConfig.Ulimits[0].Soft",
        ),
        (
            serde_json::json!([{"Name":"nofile","Soft":0,"Hard":false}]),
            "$.HostConfig.Ulimits[0].Hard",
        ),
        (
            serde_json::json!([
                {"Name":"nofile","Soft":0,"Hard":0},
                {"Name":"nproc","Soft":0,"Hard":false}
            ]),
            "$.HostConfig.Ulimits[1].Hard",
        ),
    ] {
        let body = serde_json::json!({
            "Id":"container-a",
            "Name":"a",
            "HostConfig":{"Ulimits":ulimits}
        });
        let mut responses = fixture_responses("6.1.0")?;
        responses[8] = json(serde_json::to_vec(&body)?)?;
        let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
        let observation = &inventory
            .section(ResourceKind::Container)
            .ok_or("containers")?
            .observations()[0];
        let ResourceDetails::Container(container) = observation.details() else {
            return Err("fixture must remain a container observation".into());
        };
        assert!(
            container
                .resource_controls()
                .observed()
                .is_some_and(|value| value.value().ulimits().is_malformed())
        );
        assert!(observation.header().findings().iter().any(|finding| {
            finding.code() == DiagnosticCode::ResourceMalformed && finding.field_path() == Some(path)
        }));
    }
    Ok(())
}

fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[tokio::test]
async fn creation_command_sentinels_never_leak_from_acquisition_debug_or_snapshot()
-> Result<(), Box<dyn std::error::Error>> {
    use std::fmt::Write as _;

    let mut responses = fixture_responses("6.1.0")?;
    responses[8] = json(
        r#"{
          "Id":"container-a","Name":"a",
          "Image":"SENTINEL_CREATE_LOCAL_IMAGE","ImageName":"SENTINEL_CREATE_CONFIGURED_IMAGE",
          "Mounts":[{"Type":"bind","Source":"/SENTINEL_CREATE_HOST_PATH","Destination":"/data","Mode":"Z","Options":["Z"],"RW":true}],
          "Config":{"CreateCommand":["podman","create","--env","SENTINEL_CREATE_ENV=SENTINEL_CREATE_ENV_VALUE","--secret","SENTINEL_CREATE_SECRET","--credential","SENTINEL_CREATE_CREDENTIAL","--volume","/SENTINEL_CREATE_HOST_PATH:/data:Z","SENTINEL_CREATE_CONFIGURED_IMAGE","SENTINEL_CREATE_POST_IMAGE"]},
          "HostConfig":{"Binds":["/SENTINEL_CREATE_HOST_PATH:/data:Z"]}
        }"#,
    )?;
    let inventory = acquire_inventory(&RecordingTransport::new(responses), AcquisitionOptions::redacted()).await?;
    let snapshot = podman_lens::snapshot::v1::inventory(&inventory);
    let mut debug = format!("{inventory:?}");
    for section in inventory.sections() {
        for observation in section.observations() {
            write!(debug, "{:?}", observation.details())?;
            write!(debug, "{:?}", observation.header().findings())?;
        }
    }
    let snapshot = serde_json::to_string(&snapshot)?;
    for sentinel in [
        "SENTINEL_CREATE_LOCAL_IMAGE",
        "SENTINEL_CREATE_CONFIGURED_IMAGE",
        "SENTINEL_CREATE_ENV",
        "SENTINEL_CREATE_ENV_VALUE",
        "SENTINEL_CREATE_SECRET",
        "SENTINEL_CREATE_CREDENTIAL",
        "SENTINEL_CREATE_HOST_PATH",
        "SENTINEL_CREATE_POST_IMAGE",
    ] {
        assert!(!debug.contains(sentinel), "debug leaked {sentinel}");
        assert!(!snapshot.contains(sentinel), "snapshot leaked {sentinel}");
    }
    Ok(())
}
