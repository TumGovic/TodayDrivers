use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WfpBaselineStatusSnapshot {
    pub session_mode: String,
    pub provider_present: bool,
    pub sublayer_present: bool,
    pub callouts_present: u32,
    pub filters_present: u32,
    pub baseline_applied: bool,
    #[serde(default)]
    pub last_error: Option<String>,
}

impl WfpBaselineStatusSnapshot {
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            session_mode: "user_mode".to_string(),
            provider_present: false,
            sublayer_present: false,
            callouts_present: 0,
            filters_present: 0,
            baseline_applied: false,
            last_error: Some(message.into()),
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::WfpBaselineStatusSnapshot;
    use crate::policy::TodayPolicyDocument;
    use crate::wfp_policy::{compile_policy_filters, CompiledFilterAction, CompiledWfpFilterSpec};
    use std::ffi::c_void;
    use std::ptr;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        ERROR_SUCCESS, FWP_E_ALREADY_EXISTS, FWP_E_CALLOUT_NOT_FOUND, FWP_E_FILTER_NOT_FOUND,
        FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
    };
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmCalloutAdd0, FwpmCalloutDeleteByKey0, FwpmCalloutGetByKey0,
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
        FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0,
        FwpmFreeMemory0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmProviderGetByKey0,
        FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0,
        FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0, FWPM_ACTION0,
        FWPM_ACTION0_0, FWPM_CALLOUT0, FWPM_CONDITION_ALE_APP_ID, FWPM_DISPLAY_DATA0,
        FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SUBLAYER0,
        FWPM_FILTER0_0,
        FWPM_CONDITION_IP_PROTOCOL,
        FWP_ACTION_CALLOUT_INSPECTION, FWP_ACTION_CALLOUT_TERMINATING,
        FWP_ACTION_CALLOUT_UNKNOWN, FWP_BYTE_BLOB,
        FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
        FWP_CONDITION_VALUE0_0, FWP_EMPTY, FWP_MATCH_EQUAL, FWP_UINT64, FWP_UINT8,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_CONNECT_REDIRECT_V4, FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
        FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
        FWPM_LAYER_DATAGRAM_DATA_V4, FWPM_LAYER_DATAGRAM_DATA_V6, FWP_VALUE0,
        FWP_VALUE0_0,
    };
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;
    use windows_sys::core::GUID;

    const TODAY_WFP_PROVIDER_NAME: &str = "TodayClient WFP Provider";
    const TODAY_WFP_PROVIDER_DESCRIPTION: &str =
        "Provider for TodayClient policy mode callouts";
    const TODAY_WFP_SUBLAYER_NAME: &str = "TodayClient Policy Sublayer";
    const TODAY_WFP_SUBLAYER_DESCRIPTION: &str = "Pre-capture policy routing for TodayClient";
    const TODAY_WFP_FILTER_DESCRIPTION: &str = "TodayClient inspect baseline for ALE auth connect";
    const TODAY_WFP_SERVICE_NAME: &str = "TodayWfp";
    const TODAY_WFP_SESSION_NAME: &str = "TodayClient PolicySvc Session";
    const TODAY_WFP_SESSION_DESCRIPTION: &str = "Dynamic WFP session owned by TodayPolicySvc";
    const TODAY_WFP_FILTER_ACTION_VPN_INSPECT: u16 = 0x01;
    const TODAY_WFP_FILTER_ACTION_BLOCK: u16 = 0x02;
    const TODAY_WFP_FILTER_LAYER_AUTH_CONNECT_V4: u16 = 0x01;
    const TODAY_WFP_FILTER_LAYER_AUTH_CONNECT_V6: u16 = 0x02;
    const TODAY_WFP_FILTER_LAYER_CONNECT_REDIRECT_V4: u16 = 0x03;
    const TODAY_WFP_FILTER_LAYER_CONNECT_REDIRECT_V6: u16 = 0x04;
    const TODAY_WFP_FILTER_LAYER_FLOW_ESTABLISHED_V4: u16 = 0x05;
    const TODAY_WFP_FILTER_LAYER_FLOW_ESTABLISHED_V6: u16 = 0x06;
    const TODAY_WFP_FILTER_SIGNATURE: [u8; 4] = *b"TWFP";

    const TODAY_WFP_PROVIDER_GUID: GUID =
        GUID::from_u128(0x5c103f49_5063_4f90_90ac_5b505b662e65);
    const TODAY_WFP_SUBLAYER_GUID: GUID =
        GUID::from_u128(0x3a29d010_59e2_4960_826b_433c2c248c9f);
    const TODAY_WFP_AUTH_CONNECT_V4_CALLOUT_GUID: GUID =
        GUID::from_u128(0x8d9f7603_3483_44f9_96c0_80fb194ae428);
    const TODAY_WFP_AUTH_CONNECT_V6_CALLOUT_GUID: GUID =
        GUID::from_u128(0x7526b85e_4a63_4d5c_9970_2cac7aa5c28f);
    const TODAY_WFP_CONNECT_REDIRECT_V4_CALLOUT_GUID: GUID =
        GUID::from_u128(0x6f8984ec_3ba3_4300_91ad_30df4f8e0c6d);
    const TODAY_WFP_CONNECT_REDIRECT_V6_CALLOUT_GUID: GUID =
        GUID::from_u128(0x8fd12dbf_4fd4_42db_9b6b_2d85602b1f8f);
    const TODAY_WFP_DATAGRAM_DATA_V4_CALLOUT_GUID: GUID =
        GUID::from_u128(0x53a54f4c_6cf1_4f32_91c4_4dcd120466b3);
    const TODAY_WFP_DATAGRAM_DATA_V6_CALLOUT_GUID: GUID =
        GUID::from_u128(0xb17fb5b1_068f_4a2b_938f_a1cbf71d4aa8);
    const TODAY_WFP_ALE_FLOW_ESTABLISHED_V4_CALLOUT_GUID: GUID =
        GUID::from_u128(0x2cc26c57_0db5_4dc8_8e1d_3ef5c22d6f01);
    const TODAY_WFP_ALE_FLOW_ESTABLISHED_V6_CALLOUT_GUID: GUID =
        GUID::from_u128(0x7e96c0ab_0b3f_4be7_aae3_2f6ea3c38f0d);
    const TODAY_WFP_AUTH_CONNECT_V4_FILTER_GUID: GUID =
        GUID::from_u128(0x79985127_930f_4468_8f44_2e1f03101c55);
    const TODAY_WFP_AUTH_CONNECT_V6_FILTER_GUID: GUID =
        GUID::from_u128(0x8eef3f0e_ef91_4bd4_a143_844ce33bd767);
    const TODAY_WFP_DATAGRAM_DATA_V4_FILTER_GUID: GUID =
        GUID::from_u128(0x6cd917d1_2f6d_49b4_a0c3_4a7a7d284d66);
    const TODAY_WFP_DATAGRAM_DATA_V6_FILTER_GUID: GUID =
        GUID::from_u128(0x8e6c9ab8_4020_490a_a462_20369c0cd875);
    const TODAY_WFP_IPPROTO_TCP: u8 = 6;
    const TODAY_WFP_IPPROTO_UDP: u8 = 17;
    struct EngineHandle(HANDLE);

    impl Drop for EngineHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FwpmEngineClose0(self.0);
                }
            }
        }
    }

    struct FilterEnumHandle {
        engine: HANDLE,
        handle: HANDLE,
    }

    impl Drop for FilterEnumHandle {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    let _ = FwpmFilterDestroyEnumHandle0(self.engine, self.handle);
                }
            }
        }
    }

    pub fn query_wfp_baseline_status() -> Result<WfpBaselineStatusSnapshot, String> {
        let engine = open_engine()?;
        let provider_present = provider_present(engine.0)?;
        let sublayer_present = sublayer_present(engine.0)?;
        let auth_connect_v4_present = callout_present(engine.0, &TODAY_WFP_AUTH_CONNECT_V4_CALLOUT_GUID)?;
        let auth_connect_v6_present = callout_present(engine.0, &TODAY_WFP_AUTH_CONNECT_V6_CALLOUT_GUID)?;
        let connect_redirect_v4_present =
            callout_present(engine.0, &TODAY_WFP_CONNECT_REDIRECT_V4_CALLOUT_GUID)?;
        let connect_redirect_v6_present =
            callout_present(engine.0, &TODAY_WFP_CONNECT_REDIRECT_V6_CALLOUT_GUID)?;
        let datagram_v4_present = callout_present(engine.0, &TODAY_WFP_DATAGRAM_DATA_V4_CALLOUT_GUID)?;
        let datagram_v6_present = callout_present(engine.0, &TODAY_WFP_DATAGRAM_DATA_V6_CALLOUT_GUID)?;
        let flow_established_v4_present =
            callout_present(engine.0, &TODAY_WFP_ALE_FLOW_ESTABLISHED_V4_CALLOUT_GUID)?;
        let flow_established_v6_present =
            callout_present(engine.0, &TODAY_WFP_ALE_FLOW_ESTABLISHED_V6_CALLOUT_GUID)?;
        let callouts_present = [
            auth_connect_v4_present,
            auth_connect_v6_present,
            connect_redirect_v4_present,
            connect_redirect_v6_present,
            datagram_v4_present,
            datagram_v6_present,
            flow_established_v4_present,
            flow_established_v6_present,
        ]
        .into_iter()
        .filter(|present| *present)
        .count() as u32;
        let udp_callout_state_consistent =
            datagram_v4_present == flow_established_v4_present
                && datagram_v6_present == flow_established_v6_present;
        let filters_present = if provider_present {
            count_provider_filters(engine.0)?
        } else {
            0
        };

        Ok(WfpBaselineStatusSnapshot {
            session_mode: "user_mode".to_string(),
            provider_present,
            sublayer_present,
            callouts_present,
            filters_present,
            baseline_applied: provider_present
                && sublayer_present
                && auth_connect_v4_present
                && auth_connect_v6_present
                && connect_redirect_v4_present
                && connect_redirect_v6_present
                && udp_callout_state_consistent
                && filters_present > 0,
            last_error: None,
        })
    }

    pub fn apply_wfp_baseline(policy: &TodayPolicyDocument) -> Result<WfpBaselineStatusSnapshot, String> {
        let engine = open_engine()?;
        let status = unsafe { FwpmTransactionBegin0(engine.0, 0) };
        ensure_status(status, "FwpmTransactionBegin0")?;

        let result = (|| {
            let compiled_filters = compile_policy_filters(policy)?;
            let has_vpn_filters = compiled_filters
                .iter()
                .any(|compiled| matches!(compiled.action, CompiledFilterAction::VpnInspect));
            delete_all_provider_filters(engine.0)?;
            add_provider(engine.0)?;
            add_sublayer(engine.0)?;
            add_callout(
                engine.0,
                TODAY_WFP_AUTH_CONNECT_V4_CALLOUT_GUID,
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                "ale_auth_connect_v4",
            )?;
            add_callout(
                engine.0,
                TODAY_WFP_AUTH_CONNECT_V6_CALLOUT_GUID,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                "ale_auth_connect_v6",
            )?;
            add_callout(
                engine.0,
                TODAY_WFP_CONNECT_REDIRECT_V4_CALLOUT_GUID,
                FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
                "ale_connect_redirect_v4",
            )?;
            add_callout(
                engine.0,
                TODAY_WFP_CONNECT_REDIRECT_V6_CALLOUT_GUID,
                FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
                "ale_connect_redirect_v6",
            )?;
            if has_vpn_filters {
                add_callout(
                    engine.0,
                    TODAY_WFP_DATAGRAM_DATA_V4_CALLOUT_GUID,
                    FWPM_LAYER_DATAGRAM_DATA_V4,
                    "datagram_data_v4",
                )?;
                add_callout(
                    engine.0,
                    TODAY_WFP_DATAGRAM_DATA_V6_CALLOUT_GUID,
                    FWPM_LAYER_DATAGRAM_DATA_V6,
                    "datagram_data_v6",
                )?;
                add_callout(
                    engine.0,
                    TODAY_WFP_ALE_FLOW_ESTABLISHED_V4_CALLOUT_GUID,
                    FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4,
                    "ale_flow_established_v4",
                )?;
                add_callout(
                    engine.0,
                    TODAY_WFP_ALE_FLOW_ESTABLISHED_V6_CALLOUT_GUID,
                    FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
                    "ale_flow_established_v6",
                )?;
            }
            if compiled_filters.is_empty() {
                add_filter(
                    engine.0,
                    TODAY_WFP_AUTH_CONNECT_V4_FILTER_GUID,
                    TODAY_WFP_AUTH_CONNECT_V4_CALLOUT_GUID,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    "ale_auth_connect_v4",
                )?;
                add_filter(
                    engine.0,
                    TODAY_WFP_AUTH_CONNECT_V6_FILTER_GUID,
                    TODAY_WFP_AUTH_CONNECT_V6_CALLOUT_GUID,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    "ale_auth_connect_v6",
                )?;
            } else {
                for compiled in &compiled_filters {
                    add_policy_filters(engine.0, compiled)?;
                }
                if has_vpn_filters {
                    add_udp_datagram_filter(
                        engine.0,
                        TODAY_WFP_DATAGRAM_DATA_V4_FILTER_GUID,
                        TODAY_WFP_DATAGRAM_DATA_V4_CALLOUT_GUID,
                        FWPM_LAYER_DATAGRAM_DATA_V4,
                        "datagram_data_v4",
                    )?;
                    add_udp_datagram_filter(
                        engine.0,
                        TODAY_WFP_DATAGRAM_DATA_V6_FILTER_GUID,
                        TODAY_WFP_DATAGRAM_DATA_V6_CALLOUT_GUID,
                        FWPM_LAYER_DATAGRAM_DATA_V6,
                        "datagram_data_v6",
                    )?;
                }
            }
            Ok::<(), String>(())
        })();

        match result {
            Ok(()) => {
                let status = unsafe { FwpmTransactionCommit0(engine.0) };
                ensure_status(status, "FwpmTransactionCommit0")?;
                query_wfp_baseline_status()
            }
            Err(err) => {
                unsafe {
                    FwpmTransactionAbort0(engine.0);
                }
                Err(err)
            }
        }
    }

    pub fn remove_wfp_baseline() -> Result<WfpBaselineStatusSnapshot, String> {
        let engine = open_engine()?;
        let status = unsafe { FwpmTransactionBegin0(engine.0, 0) };
        ensure_status(status, "FwpmTransactionBegin0")?;

        let result = (|| {
            delete_all_provider_filters(engine.0)?;
            delete_if_exists(
                unsafe { FwpmCalloutDeleteByKey0(engine.0, &TODAY_WFP_AUTH_CONNECT_V4_CALLOUT_GUID) },
                FWP_E_CALLOUT_NOT_FOUND,
                "FwpmCalloutDeleteByKey0(v4)",
            )?;
            delete_if_exists(
                unsafe { FwpmCalloutDeleteByKey0(engine.0, &TODAY_WFP_AUTH_CONNECT_V6_CALLOUT_GUID) },
                FWP_E_CALLOUT_NOT_FOUND,
                "FwpmCalloutDeleteByKey0(v6)",
            )?;
            delete_if_exists(
                unsafe { FwpmCalloutDeleteByKey0(engine.0, &TODAY_WFP_CONNECT_REDIRECT_V4_CALLOUT_GUID) },
                FWP_E_CALLOUT_NOT_FOUND,
                "FwpmCalloutDeleteByKey0(connect_redirect_v4)",
            )?;
            delete_if_exists(
                unsafe { FwpmCalloutDeleteByKey0(engine.0, &TODAY_WFP_CONNECT_REDIRECT_V6_CALLOUT_GUID) },
                FWP_E_CALLOUT_NOT_FOUND,
                "FwpmCalloutDeleteByKey0(connect_redirect_v6)",
            )?;
            delete_if_exists(
                unsafe { FwpmCalloutDeleteByKey0(engine.0, &TODAY_WFP_DATAGRAM_DATA_V4_CALLOUT_GUID) },
                FWP_E_CALLOUT_NOT_FOUND,
                "FwpmCalloutDeleteByKey0(datagram_data_v4)",
            )?;
            delete_if_exists(
                unsafe { FwpmCalloutDeleteByKey0(engine.0, &TODAY_WFP_DATAGRAM_DATA_V6_CALLOUT_GUID) },
                FWP_E_CALLOUT_NOT_FOUND,
                "FwpmCalloutDeleteByKey0(datagram_data_v6)",
            )?;
            delete_if_exists(
                unsafe { FwpmCalloutDeleteByKey0(engine.0, &TODAY_WFP_ALE_FLOW_ESTABLISHED_V4_CALLOUT_GUID) },
                FWP_E_CALLOUT_NOT_FOUND,
                "FwpmCalloutDeleteByKey0(ale_flow_established_v4)",
            )?;
            delete_if_exists(
                unsafe { FwpmCalloutDeleteByKey0(engine.0, &TODAY_WFP_ALE_FLOW_ESTABLISHED_V6_CALLOUT_GUID) },
                FWP_E_CALLOUT_NOT_FOUND,
                "FwpmCalloutDeleteByKey0(ale_flow_established_v6)",
            )?;
            delete_if_exists(
                unsafe { FwpmSubLayerDeleteByKey0(engine.0, &TODAY_WFP_SUBLAYER_GUID) },
                FWP_E_SUBLAYER_NOT_FOUND,
                "FwpmSubLayerDeleteByKey0",
            )?;
            delete_if_exists(
                unsafe { FwpmProviderDeleteByKey0(engine.0, &TODAY_WFP_PROVIDER_GUID) },
                FWP_E_PROVIDER_NOT_FOUND,
                "FwpmProviderDeleteByKey0",
            )?;
            Ok::<(), String>(())
        })();

        match result {
            Ok(()) => {
                let status = unsafe { FwpmTransactionCommit0(engine.0) };
                ensure_status(status, "FwpmTransactionCommit0")?;
                query_wfp_baseline_status()
            }
            Err(err) => {
                unsafe {
                    FwpmTransactionAbort0(engine.0);
                }
                Err(err)
            }
        }
    }

    fn open_engine() -> Result<EngineHandle, String> {
        let mut session_name = wide_null(TODAY_WFP_SESSION_NAME);
        let mut session_description = wide_null(TODAY_WFP_SESSION_DESCRIPTION);
        let mut session = FWPM_SESSION0::default();
        session.displayData = FWPM_DISPLAY_DATA0 {
            name: session_name.as_mut_ptr(),
            description: session_description.as_mut_ptr(),
        };

        let mut handle = null_mut();
        let status = unsafe {
            FwpmEngineOpen0(
                null(),
                RPC_C_AUTHN_DEFAULT as u32,
                null(),
                &session,
                &mut handle,
            )
        };
        ensure_status(status, "FwpmEngineOpen0")?;
        Ok(EngineHandle(handle))
    }

    fn add_provider(engine: HANDLE) -> Result<(), String> {
        let mut provider_name = wide_null(TODAY_WFP_PROVIDER_NAME);
        let mut provider_description = wide_null(TODAY_WFP_PROVIDER_DESCRIPTION);
        let mut service_name = wide_null(TODAY_WFP_SERVICE_NAME);
        let mut provider = FWPM_PROVIDER0::default();
        provider.providerKey = TODAY_WFP_PROVIDER_GUID;
        provider.displayData = FWPM_DISPLAY_DATA0 {
            name: provider_name.as_mut_ptr(),
            description: provider_description.as_mut_ptr(),
        };
        provider.serviceName = service_name.as_mut_ptr();

        let status = unsafe { FwpmProviderAdd0(engine, &provider, null_mut()) };
        tolerate_already_exists(status, "FwpmProviderAdd0")
    }

    fn add_sublayer(engine: HANDLE) -> Result<(), String> {
        let mut name = wide_null(TODAY_WFP_SUBLAYER_NAME);
        let mut description = wide_null(TODAY_WFP_SUBLAYER_DESCRIPTION);
        let mut provider_key = TODAY_WFP_PROVIDER_GUID;
        let mut sublayer = FWPM_SUBLAYER0::default();
        sublayer.subLayerKey = TODAY_WFP_SUBLAYER_GUID;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: description.as_mut_ptr(),
        };
        sublayer.providerKey = &mut provider_key;
        sublayer.weight = 0x7000;

        let status = unsafe { FwpmSubLayerAdd0(engine, &sublayer, null_mut()) };
        tolerate_already_exists(status, "FwpmSubLayerAdd0")
    }

    fn add_callout(
        engine: HANDLE,
        callout_key: GUID,
        layer_key: GUID,
        name_text: &str,
    ) -> Result<(), String> {
        let mut name = wide_null(name_text);
        let mut description = wide_null(TODAY_WFP_FILTER_DESCRIPTION);
        let mut provider_key = TODAY_WFP_PROVIDER_GUID;
        let mut callout = FWPM_CALLOUT0::default();
        callout.calloutKey = callout_key;
        callout.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: description.as_mut_ptr(),
        };
        callout.providerKey = &mut provider_key;
        callout.applicableLayer = layer_key;

        let status = unsafe { FwpmCalloutAdd0(engine, &callout, null_mut(), null_mut()) };
        tolerate_already_exists(status, "FwpmCalloutAdd0")
    }

    fn add_filter(
        engine: HANDLE,
        filter_key: GUID,
        callout_key: GUID,
        layer_key: GUID,
        name_text: &str,
    ) -> Result<(), String> {
        let mut name = wide_null(name_text);
        let mut description = wide_null(TODAY_WFP_FILTER_DESCRIPTION);
        let mut provider_key = TODAY_WFP_PROVIDER_GUID;
        let mut filter = FWPM_FILTER0::default();
        filter.filterKey = filter_key;
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: description.as_mut_ptr(),
        };
        filter.providerKey = &mut provider_key;
        filter.layerKey = layer_key;
        filter.subLayerKey = TODAY_WFP_SUBLAYER_GUID;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_EMPTY,
            ..Default::default()
        };
        filter.action = FWPM_ACTION0 {
            r#type: FWP_ACTION_CALLOUT_INSPECTION,
            Anonymous: FWPM_ACTION0_0 { calloutKey: callout_key },
        };
        filter.Anonymous = FWPM_FILTER0_0 { rawContext: 0 };

        let status = unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) };
        tolerate_already_exists(status, "FwpmFilterAdd0")
    }

    fn add_udp_datagram_filter(
        engine: HANDLE,
        filter_key: GUID,
        callout_key: GUID,
        layer_key: GUID,
        name_text: &str,
    ) -> Result<(), String> {
        let mut name = wide_null(name_text);
        let mut description = wide_null("TodayClient UDP datagram foundation");
        let mut provider_key = TODAY_WFP_PROVIDER_GUID;
        let mut ip_protocol_condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint8: TODAY_WFP_IPPROTO_UDP,
                },
            },
        };
        let mut filter = FWPM_FILTER0::default();
        filter.filterKey = filter_key;
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: description.as_mut_ptr(),
        };
        filter.providerKey = &mut provider_key;
        filter.layerKey = layer_key;
        filter.subLayerKey = TODAY_WFP_SUBLAYER_GUID;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_EMPTY,
            ..Default::default()
        };
        filter.numFilterConditions = 1;
        filter.filterCondition = &mut ip_protocol_condition;
        filter.action = FWPM_ACTION0 {
            r#type: FWP_ACTION_CALLOUT_UNKNOWN,
            Anonymous: FWPM_ACTION0_0 { calloutKey: callout_key },
        };
        filter.Anonymous = FWPM_FILTER0_0 { rawContext: 0 };

        let status = unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) };
        tolerate_already_exists(status, "FwpmFilterAdd0(datagram)")
    }

    fn add_policy_filters(engine: HANDLE, compiled: &CompiledWfpFilterSpec) -> Result<(), String> {
        add_policy_filter_for_layer(engine, compiled, FWPM_LAYER_ALE_AUTH_CONNECT_V4)?;
        add_policy_filter_for_layer(engine, compiled, FWPM_LAYER_ALE_AUTH_CONNECT_V6)?;
        if matches!(compiled.action, CompiledFilterAction::VpnInspect) {
            add_policy_filter_for_layer(engine, compiled, FWPM_LAYER_ALE_CONNECT_REDIRECT_V4)?;
            add_policy_filter_for_layer(engine, compiled, FWPM_LAYER_ALE_CONNECT_REDIRECT_V6)?;
            add_udp_flow_established_policy_filter(
                engine,
                compiled,
                FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4,
            )?;
            add_udp_flow_established_policy_filter(
                engine,
                compiled,
                FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
            )?;
        }
        Ok(())
    }

    fn add_udp_flow_established_policy_filter(
        engine: HANDLE,
        compiled: &CompiledWfpFilterSpec,
        layer_key: GUID,
    ) -> Result<(), String> {
        let is_v4 = guid_eq(&layer_key, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4);
        let mut name = wide_null(&format!(
            "{} [{}]",
            compiled.rule_name,
            if is_v4 { "flow_v4" } else { "flow_v6" }
        ));
        let mut description = wide_null("TodayClient UDP flow-established tracking");
        let mut provider_key = TODAY_WFP_PROVIDER_GUID;
        let mut app_id = FWP_BYTE_BLOB {
            size: compiled.app_id.len() as u32,
            data: compiled.app_id.as_ptr() as *mut u8,
        };
        let mut conditions = [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: &mut app_id,
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint8: TODAY_WFP_IPPROTO_UDP,
                    },
                },
            },
        ];
        let mut weight = u64::MAX - compiled.priority as u64;
        let callout_key = if is_v4 {
            TODAY_WFP_ALE_FLOW_ESTABLISHED_V4_CALLOUT_GUID
        } else {
            TODAY_WFP_ALE_FLOW_ESTABLISHED_V6_CALLOUT_GUID
        };
        let filter_key = build_policy_filter_key(compiled, &layer_key);

        let mut filter = FWPM_FILTER0::default();
        filter.filterKey = filter_key;
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: description.as_mut_ptr(),
        };
        filter.providerKey = &mut provider_key;
        filter.layerKey = layer_key;
        filter.subLayerKey = TODAY_WFP_SUBLAYER_GUID;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 { uint64: &mut weight },
        };
        filter.numFilterConditions = conditions.len() as u32;
        filter.filterCondition = conditions.as_mut_ptr();
        filter.Anonymous = FWPM_FILTER0_0 { rawContext: 0 };
        filter.action = FWPM_ACTION0 {
            r#type: FWP_ACTION_CALLOUT_INSPECTION,
            Anonymous: FWPM_ACTION0_0 { calloutKey: callout_key },
        };

        let status = unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) };
        ensure_status(status, "FwpmFilterAdd0(flow_established)")
    }

    fn add_policy_filter_for_layer(
        engine: HANDLE,
        compiled: &CompiledWfpFilterSpec,
        layer_key: GUID,
    ) -> Result<(), String> {
        let is_v4 = guid_eq(&layer_key, &FWPM_LAYER_ALE_AUTH_CONNECT_V4)
            || guid_eq(&layer_key, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V4);
        let mut name = wide_null(&format!(
            "{} [{}]",
            compiled.rule_name,
            if is_v4 {
                "v4"
            } else {
                "v6"
            }
        ));
        let mut description = wide_null(TODAY_WFP_FILTER_DESCRIPTION);
        let mut provider_key = TODAY_WFP_PROVIDER_GUID;
        let mut app_id = FWP_BYTE_BLOB {
            size: compiled.app_id.len() as u32,
            data: compiled.app_id.as_ptr() as *mut u8,
        };
        let mut app_condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: &mut app_id,
                },
            },
        };
        let is_connect_redirect_layer = guid_eq(&layer_key, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V4)
            || guid_eq(&layer_key, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V6);
        let ip_protocol_condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint8: TODAY_WFP_IPPROTO_TCP,
                },
            },
        };
        let mut conditions = [app_condition, ip_protocol_condition];
        let mut weight = u64::MAX - compiled.priority as u64;
        let (callout_key, action_type) = if guid_eq(&layer_key, &FWPM_LAYER_ALE_AUTH_CONNECT_V4) {
            (TODAY_WFP_AUTH_CONNECT_V4_CALLOUT_GUID, match compiled.action {
                CompiledFilterAction::VpnInspect => FWP_ACTION_CALLOUT_INSPECTION,
                CompiledFilterAction::Block => FWP_ACTION_CALLOUT_TERMINATING,
            })
        } else if guid_eq(&layer_key, &FWPM_LAYER_ALE_AUTH_CONNECT_V6) {
            (TODAY_WFP_AUTH_CONNECT_V6_CALLOUT_GUID, match compiled.action {
                CompiledFilterAction::VpnInspect => FWP_ACTION_CALLOUT_INSPECTION,
                CompiledFilterAction::Block => FWP_ACTION_CALLOUT_TERMINATING,
            })
        } else if guid_eq(&layer_key, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V4) {
            (TODAY_WFP_CONNECT_REDIRECT_V4_CALLOUT_GUID, FWP_ACTION_CALLOUT_UNKNOWN)
        } else if guid_eq(&layer_key, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V6) {
            (TODAY_WFP_CONNECT_REDIRECT_V6_CALLOUT_GUID, FWP_ACTION_CALLOUT_UNKNOWN)
        } else {
            return Err("unsupported layer for policy filter".to_string());
        };
        let filter_key = build_policy_filter_key(compiled, &layer_key);

        let mut filter = FWPM_FILTER0::default();
        filter.filterKey = filter_key;
        filter.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: description.as_mut_ptr(),
        };
        filter.providerKey = &mut provider_key;
        filter.layerKey = layer_key;
        filter.subLayerKey = TODAY_WFP_SUBLAYER_GUID;
        filter.weight = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 { uint64: &mut weight },
        };
        filter.numFilterConditions = if is_connect_redirect_layer {
            conditions.len() as u32
        } else {
            1
        };
        filter.filterCondition = if is_connect_redirect_layer {
            conditions.as_mut_ptr()
        } else {
            &mut app_condition
        };
        filter.Anonymous = FWPM_FILTER0_0 { rawContext: 0 };
        filter.action = FWPM_ACTION0 {
            r#type: action_type,
            Anonymous: FWPM_ACTION0_0 { calloutKey: callout_key },
        };

        let status = unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) };
        ensure_status(status, "FwpmFilterAdd0(policy)")
    }

    fn build_policy_filter_key(compiled: &CompiledWfpFilterSpec, layer_key: &GUID) -> GUID {
        let layer_code = if guid_eq(layer_key, &FWPM_LAYER_ALE_AUTH_CONNECT_V4) {
            TODAY_WFP_FILTER_LAYER_AUTH_CONNECT_V4
        } else if guid_eq(layer_key, &FWPM_LAYER_ALE_AUTH_CONNECT_V6) {
            TODAY_WFP_FILTER_LAYER_AUTH_CONNECT_V6
        } else if guid_eq(layer_key, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V4) {
            TODAY_WFP_FILTER_LAYER_CONNECT_REDIRECT_V4
        } else if guid_eq(layer_key, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4) {
            TODAY_WFP_FILTER_LAYER_FLOW_ESTABLISHED_V4
        } else if guid_eq(layer_key, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6) {
            TODAY_WFP_FILTER_LAYER_FLOW_ESTABLISHED_V6
        } else {
            TODAY_WFP_FILTER_LAYER_CONNECT_REDIRECT_V6
        };
        let action = match compiled.action {
            CompiledFilterAction::VpnInspect => TODAY_WFP_FILTER_ACTION_VPN_INSPECT,
            CompiledFilterAction::Block => TODAY_WFP_FILTER_ACTION_BLOCK,
        };
        let path_tag = compiled.path_tag.to_le_bytes();
        GUID {
            data1: compiled.rule_tag,
            data2: (compiled.priority & 0xFFFF) as u16,
            data3: (((compiled.priority >> 16) & 0x00FF) as u16)
                | (action << 8)
                | (layer_code << 12),
            data4: [
                path_tag[0],
                path_tag[1],
                path_tag[2],
                path_tag[3],
                TODAY_WFP_FILTER_SIGNATURE[0],
                TODAY_WFP_FILTER_SIGNATURE[1],
                TODAY_WFP_FILTER_SIGNATURE[2],
                TODAY_WFP_FILTER_SIGNATURE[3],
            ],
        }
    }

    fn count_provider_filters(engine: HANDLE) -> Result<u32, String> {
        let mut total = 0u32;
        total += count_provider_filters_for_layer(engine, FWPM_LAYER_ALE_AUTH_CONNECT_V4)?;
        total += count_provider_filters_for_layer(engine, FWPM_LAYER_ALE_AUTH_CONNECT_V6)?;
        total += count_provider_filters_for_layer(engine, FWPM_LAYER_ALE_CONNECT_REDIRECT_V4)?;
        total += count_provider_filters_for_layer(engine, FWPM_LAYER_ALE_CONNECT_REDIRECT_V6)?;
        total += count_provider_filters_for_layer(engine, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4)?;
        total += count_provider_filters_for_layer(engine, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6)?;
        total += count_provider_filters_for_layer(engine, FWPM_LAYER_DATAGRAM_DATA_V4)?;
        total += count_provider_filters_for_layer(engine, FWPM_LAYER_DATAGRAM_DATA_V6)?;
        Ok(total)
    }

    fn count_provider_filters_for_layer(engine: HANDLE, layer_key: GUID) -> Result<u32, String> {
        let enum_handle = create_filter_enum_handle(engine)?;
        let mut total = 0u32;

        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut returned = 0u32;
            let status = unsafe { FwpmFilterEnum0(engine, enum_handle.handle, 64, &mut entries, &mut returned) };
            ensure_status(status, "FwpmFilterEnum0")?;
            if returned == 0 {
                free_fwpm_ptr(entries as *mut c_void);
                break;
            }
            let slice = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
            total += slice
                .iter()
                .filter_map(|entry| unsafe { entry.as_ref() })
                .filter(|filter| filter_owned_by_today_on_layer(filter, &layer_key))
                .count() as u32;
            free_fwpm_ptr(entries as *mut c_void);
        }

        Ok(total)
    }

    fn delete_all_provider_filters(engine: HANDLE) -> Result<(), String> {
        delete_provider_filters_for_layer(engine, FWPM_LAYER_ALE_AUTH_CONNECT_V4)?;
        delete_provider_filters_for_layer(engine, FWPM_LAYER_ALE_AUTH_CONNECT_V6)?;
        delete_provider_filters_for_layer(engine, FWPM_LAYER_ALE_CONNECT_REDIRECT_V4)?;
        delete_provider_filters_for_layer(engine, FWPM_LAYER_ALE_CONNECT_REDIRECT_V6)?;
        delete_provider_filters_for_layer(engine, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4)?;
        delete_provider_filters_for_layer(engine, FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6)?;
        delete_provider_filters_for_layer(engine, FWPM_LAYER_DATAGRAM_DATA_V4)?;
        delete_provider_filters_for_layer(engine, FWPM_LAYER_DATAGRAM_DATA_V6)?;
        Ok(())
    }

    fn delete_provider_filters_for_layer(engine: HANDLE, layer_key: GUID) -> Result<(), String> {
        let enum_handle = create_filter_enum_handle(engine)?;

        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
            let mut returned = 0u32;
            let status = unsafe { FwpmFilterEnum0(engine, enum_handle.handle, 64, &mut entries, &mut returned) };
            ensure_status(status, "FwpmFilterEnum0")?;
            if returned == 0 {
                free_fwpm_ptr(entries as *mut c_void);
                break;
            }

            let slice = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
            let filter_ids: Vec<u64> = slice
                .iter()
                .filter_map(|entry| unsafe { entry.as_ref() })
                .filter(|filter| filter_owned_by_today_on_layer(filter, &layer_key))
                .map(|filter| filter.filterId)
                .collect();
            free_fwpm_ptr(entries as *mut c_void);

            for filter_id in filter_ids {
                let status = unsafe { FwpmFilterDeleteById0(engine, filter_id) };
                delete_if_exists(status, FWP_E_FILTER_NOT_FOUND, "FwpmFilterDeleteById0")?;
            }
        }

        Ok(())
    }

    fn create_filter_enum_handle(engine: HANDLE) -> Result<FilterEnumHandle, String> {
        let mut enum_handle = ptr::null_mut();
        let status = unsafe { FwpmFilterCreateEnumHandle0(engine, ptr::null(), &mut enum_handle) };
        ensure_status(status, "FwpmFilterCreateEnumHandle0")?;

        Ok(FilterEnumHandle {
            engine,
            handle: enum_handle,
        })
    }

    fn filter_owned_by_today(filter: &FWPM_FILTER0) -> bool {
        if guid_eq(&filter.subLayerKey, &TODAY_WFP_SUBLAYER_GUID) {
            return true;
        }

        unsafe {
            filter
                .providerKey
                .as_ref()
                .is_some_and(|provider_key| guid_eq(provider_key, &TODAY_WFP_PROVIDER_GUID))
        }
    }

    fn filter_owned_by_today_on_layer(filter: &FWPM_FILTER0, layer_key: &GUID) -> bool {
        guid_eq(&filter.layerKey, layer_key) && filter_owned_by_today(filter)
    }

    fn provider_present(engine: HANDLE) -> Result<bool, String> {
        let mut ptr = null_mut();
        let status = unsafe { FwpmProviderGetByKey0(engine, &TODAY_WFP_PROVIDER_GUID, &mut ptr) };
        object_exists(
            status,
            FWP_E_PROVIDER_NOT_FOUND,
            ptr as *mut c_void,
            "FwpmProviderGetByKey0",
        )
    }

    fn sublayer_present(engine: HANDLE) -> Result<bool, String> {
        let mut ptr = null_mut();
        let status = unsafe { FwpmSubLayerGetByKey0(engine, &TODAY_WFP_SUBLAYER_GUID, &mut ptr) };
        object_exists(
            status,
            FWP_E_SUBLAYER_NOT_FOUND,
            ptr as *mut c_void,
            "FwpmSubLayerGetByKey0",
        )
    }

    fn callout_present(engine: HANDLE, key: &GUID) -> Result<bool, String> {
        let mut ptr = null_mut();
        let status = unsafe { FwpmCalloutGetByKey0(engine, key, &mut ptr) };
        object_exists(
            status,
            FWP_E_CALLOUT_NOT_FOUND,
            ptr as *mut c_void,
            "FwpmCalloutGetByKey0",
        )
    }

    fn object_exists(
        status: u32,
        not_found_status: i32,
        ptr: *mut c_void,
        label: &str,
    ) -> Result<bool, String> {
        if status == ERROR_SUCCESS {
            free_fwpm_ptr(ptr);
            return Ok(true);
        }
        if status as i32 == not_found_status {
            return Ok(false);
        }
        Err(format!("{label} failed with 0x{status:08X}"))
    }

    fn tolerate_already_exists(status: u32, label: &str) -> Result<(), String> {
        if status == ERROR_SUCCESS || status as i32 == FWP_E_ALREADY_EXISTS {
            return Ok(());
        }
        Err(format!("{label} failed with 0x{status:08X}"))
    }

    fn delete_if_exists(status: u32, not_found_status: i32, label: &str) -> Result<(), String> {
        if status == ERROR_SUCCESS || status as i32 == not_found_status {
            return Ok(());
        }
        Err(format!("{label} failed with 0x{status:08X}"))
    }

    fn ensure_status(status: u32, label: &str) -> Result<(), String> {
        if status == ERROR_SUCCESS {
            return Ok(());
        }
        Err(format!("{label} failed with 0x{status:08X}"))
    }

    fn guid_eq(left: &GUID, right: &GUID) -> bool {
        left.data1 == right.data1
            && left.data2 == right.data2
            && left.data3 == right.data3
            && left.data4 == right.data4
    }

    fn free_fwpm_ptr(ptr: *mut c_void) {
        if ptr.is_null() {
            return;
        }
        let mut ptr = ptr;
        unsafe {
            FwpmFreeMemory0(&mut ptr);
        }
    }

    fn wide_null(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(windows)]
pub use imp::{apply_wfp_baseline, query_wfp_baseline_status, remove_wfp_baseline};

#[cfg(not(windows))]
pub fn query_wfp_baseline_status() -> Result<WfpBaselineStatusSnapshot, String> {
    Err("WFP baseline management is only supported on Windows".to_string())
}

#[cfg(not(windows))]
pub fn apply_wfp_baseline(
    _policy: &TodayPolicyDocument,
) -> Result<WfpBaselineStatusSnapshot, String> {
    Err("WFP baseline management is only supported on Windows".to_string())
}

#[cfg(not(windows))]
pub fn remove_wfp_baseline() -> Result<WfpBaselineStatusSnapshot, String> {
    Err("WFP baseline management is only supported on Windows".to_string())
}
