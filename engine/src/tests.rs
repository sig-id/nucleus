use super::*;
use containers::Phase;
use proptest::prelude::*;
use serde::Deserialize;
use tla_connect::{Driver, DriverError, ExtractState, Step};

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Model {
    state: String,
    pc: i64,
}
impl tla_connect::State for Model {}
struct DriverState(Phase, i64);
impl Driver for DriverState {
    type State = Model;
    fn step(&mut self, s: &Step) -> std::result::Result<(), DriverError> {
        let action = &s.action_taken;
        if matches!(action.as_str(), "Init" | "Stutter") {
            return Ok(());
        }
        let (from, op) = action.split_once('_').unwrap_or_default();
        if from == format!("{:?}", self.0).to_lowercase() {
            if let Some(next) = self.0.step(op) {
                self.0 = next;
                self.1 += 1;
                return Ok(());
            }
        }
        Err(DriverError::ActionFailed {
            action: action.clone(),
            reason: format!("invalid in {:?}", self.0),
        })
    }
}
impl ExtractState<DriverState> for Model {
    fn from_driver(d: &DriverState) -> std::result::Result<Self, DriverError> {
        Ok(Self {
            state: format!("{:?}", d.0).to_lowercase(),
            pc: d.1,
        })
    }
}
#[test]
#[ignore = "requires Apalache and repository checkout"]
fn model_replay() -> tla_connect::TlaResult<()> {
    let config = tla_connect::ApalacheConfig::builder()
        .spec("../formal/tla/NucleusEngine_Engine_Lifecycle.tla")
        .inv("NotTerminated")
        .max_length(10_usize)
        .max_traces(20_usize)
        .mode(tla_connect::ApalacheMode::Simulate)
        .build()?;
    let traces = tla_connect::generate_traces(&config)?;
    assert!(!traces.traces.is_empty());
    let _ = tla_connect::replay_traces(|| DriverState(Phase::Absent, 0), &traces.traces)?;
    Ok(())
}

proptest! {
    #[test]
    fn forbidden_transitions(ops in prop::collection::vec(0..4usize,0..100)){
        let mut state=Phase::Absent;
        for index in ops{
            let op=["create","start","exit","remove"][index];
            let next=state.step(op);
            if state==Phase::Removed||state==Phase::Running&&index!=2{
                prop_assert_eq!(next,None);
            }
            if let Some(new)=next{
                if new==Phase::Running{prop_assert!(matches!(state,Phase::Created|Phase::Exited))}
                if new==Phase::Removed{prop_assert!(matches!(state,Phase::Created|Phase::Exited))}
                state=new;
            }
        }
    }
    #[test]
    fn argv_boundary(arg in ".*"){
        let opt=Options::parse_from(["nucleusd","--runtime","/trusted/nucleus","--hardened"]);
        let a=create::plan(&opt,"test",&json!({"Image":"test","Cmd":[arg.clone()]})).unwrap().args;
        prop_assert_eq!(&a[a.len()-3..],["--","test",arg.as_str()]);
        prop_assert!(a.contains(&"--runtime=/trusted/nucleus".to_owned()));
        prop_assert!(a.contains(&"--annotation=dev.nucleus.hardened=true".to_owned()));
    }
}

#[test]
fn reject_unsupported_isolation() {
    for h in [
        json!({"Runtime":"runc"}),
        json!({"Runtime":false,"Privileged":true}),
        json!({"Privileged":true,"Runtime":"nucleus-hardened"}),
        json!({"SecurityOpt":["seccomp=unconfined"]}),
    ] {
        assert!(create::plan(
            &Options::parse_from(["nucleusd"]),
            "a",
            &json!({"Image":"test","HostConfig":h})
        )
        .is_err())
    }
}
#[test]
fn project_filters_are_conjunctive() {
    for filters in [
        json!({"label":{"project=a":true,"hash":true}}),
        json!({"label":["project=a","hash"]}),
    ] {
        assert!(adapter::matches_filters(
            &filters,
            &json!({"Labels":{"project":"a","hash":"123"}})
        ));
        assert!(!adapter::matches_filters(
            &filters,
            &json!({"Labels":{"project":"b","hash":"123"}})
        ));
        assert!(!adapter::matches_filters(
            &filters,
            &json!({"Labels":{"project":"a"}})
        ));
    }
}
#[test]
fn negotiation() {
    for path in ["/v1.43/info", "/v1.53/info", "/v1.any/info"] {
        assert!(unversioned(path).is_err())
    }
    for path in ["/info", "/v1.44/info", "/v1.52/info"] {
        assert_eq!(unversioned(path).unwrap(), "info")
    }
}

#[test]
fn default_docker_network_maps_to_cni_bridge() {
    let args = create::plan(
        &Options::parse_from(["nucleusd"]),
        "c",
        &json!({
            "Image":"app",
            "HostConfig":{"NetworkMode":"default"},
            "NetworkingConfig":{"EndpointsConfig":{"default":{}}}
        }),
    )
    .unwrap()
    .args;
    assert!(args.iter().any(|a| a == "--network=bridge"));
    assert!(!args.iter().any(|a| a == "--network=default"));
}

#[test]
fn malformed_requests_cannot_weaken_isolation() {
    for v in [
        json!({"Image":"x","Labels":"oops"}),
        json!({"Image":"x","HostConfig":{"ReadonlyRootfs":"yes"}}),
        json!({"Image":"x","HostConfig":{"CapDrop":"ALL"}}),
    ] {
        assert!(create::plan(&Options::parse_from(["nucleusd"]), "c", &v).is_err());
    }
}

#[test]
fn network_aliases_are_scoped_and_ordered() {
    let args = create::plan(
        &Options::parse_from(["nucleusd"]),
        "app",
        &json!({"Image":"test","NetworkingConfig":{"EndpointsConfig":{
            "front":{"Aliases":["web","web.svc","web"]},
            "back":{"Aliases":["api_v2"]},
            "empty":{"Aliases":null}
        }}}),
    )
    .unwrap()
    .args;
    let encoded: Vec<_> = args
        .iter()
        .filter_map(|arg| arg.strip_prefix("--annotation=dev.nucleus.network-aliases="))
        .collect();
    assert_eq!(encoded.len(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(encoded[0]).unwrap(),
        json!({"front":["web","web.svc"],"back":["api_v2"]})
    );
    for network in ["bridge", "host", "none", "container:other"] {
        assert!(create::check_alias_network(network, &["web".to_string()]).is_err());
    }
}

#[test]
fn network_aliases_are_single_hosts_fields() {
    for value in [
        json!("single"),
        json!([0]),
        json!([""]),
        json!(["a..b"]),
        json!(["a b"]),
        json!(["app\nlocalhost"]),
        json!(["x\tspoof"]),
        json!(["bad#comment"]),
        json!(["x".repeat(254)]),
    ] {
        assert_eq!(
            create::aliases(&value).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
    }
    assert!(create::aliases(&json!(["x".repeat(253)])).is_ok());
}

#[test]
fn ipv4_requests_are_per_endpoint() {
    let args = create::plan(
        &Options::parse_from(["nucleusd"]),
        "app",
        &json!({"Image":"test","NetworkingConfig":{"EndpointsConfig":{
            "red":{"IPAMConfig":{"IPv4Address":"192.0.2.2"}},
            "blue":{"IPAMConfig":{"IPv4Address":"198.51.100.2"}},
            "green":{"IPAMConfig":{"IPv4Address":"","IPv6Address":"","LinkLocalIPs":[]}}
        }}}),
    )
    .unwrap()
    .args;
    assert!(!args.iter().any(|a| a.starts_with("--ip=")));
    let encoded = args
        .iter()
        .find_map(|a| a.strip_prefix("--annotation=dev.nucleus.network-ipv4="))
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(encoded).unwrap(),
        json!({"red":"192.0.2.2","blue":"198.51.100.2"})
    );
    for ip in [
        json!(3),
        json!("0.0.0.0"),
        json!("127.0.0.1"),
        json!("169.254.0.5"),
        json!("224.0.0.1"),
        json!("192.0.2.3/24"),
        json!("::1"),
    ] {
        assert_eq!(
            create::requested_ipv4(&json!({"IPv4Address": ip}), false)
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    for opt in [
        json!({"IPv6Address":"2001:db8::1"}),
        json!({"LinkLocalIPs":["169.254.1.1"]}),
        json!({"Extra":false}),
    ] {
        assert_eq!(
            create::requested_ipv4(&opt, false).unwrap_err().0,
            StatusCode::NOT_IMPLEMENTED
        );
    }
}

#[test]
fn ipv4_checks_subnet_gateway_and_pool() {
    let mut net =
        json!({"Name":"red","Driver":"bridge","IPAM":{"Config":[{"Subnet":"192.0.2.128/25"}]}});
    for ip in [
        "192.0.2.127",
        "192.0.2.128",
        "192.0.2.129",
        "192.0.2.255",
        "192.0.3.2",
    ] {
        assert_eq!(
            create::check_ipv4(&net, ip.parse().unwrap()).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
    }
    net["IPAM"]["Config"][0]["Gateway"] = json!("192.0.2.140");
    net["IPAM"]["Config"][0]["IPRange"] = json!("192.0.2.128/28");
    create::check_ipv4(&net, "192.0.2.129".parse().unwrap()).unwrap();
    for ip in ["192.0.2.140", "192.0.2.144"] {
        assert!(create::check_ipv4(&net, ip.parse().unwrap()).is_err());
    }
    net["Name"] = json!("bridge");
    assert_eq!(
        create::check_ipv4(&net, "192.0.2.130".parse().unwrap())
            .unwrap_err()
            .0,
        StatusCode::NOT_IMPLEMENTED
    );
}
