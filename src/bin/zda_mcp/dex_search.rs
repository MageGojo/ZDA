// Modified by apizero for ZDA. See NOTICE.
//! MCP transport policy for the shared DEX and APK search.
use anyhow::Result;
use serde_json::Value;
use zda::store::dex_search::Query;

use super::{FindDexMethodsRequest, fit_reply_page};

pub(super) fn query(request: &FindDexMethodsRequest, limit: usize) -> Query<'_> {
    Query {
        name: &request.name,
        class_descriptor: request.class_descriptor.as_deref(),
        offset: request.offset.unwrap_or(0),
        member_offset: request.member_offset,
        limit,
    }
}

pub(super) fn page(value: Value, offset: usize, budget: usize) -> Result<Value> {
    if value["methods"].is_array() {
        fit_reply_page(value, "methods", offset, budget)
    } else {
        Ok(value)
    }
}
