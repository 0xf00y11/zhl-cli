//! 编码: UTF-8 | 作者: 0xf00y11 | 日期: 2026-12-28
//! 功能描述: zhl 核心数据模型（证据包清单、主机事实、事件与检测发现）。

pub mod facts;
pub mod model;

pub use facts::*;
pub use model::*;

/// 系统名称：烛龙（zhl-cli）——专业应急响应系统
pub const TOOL_NAME: &str = "烛龙";

/// 系统定位说明
pub const TOOL_TAGLINE: &str = "专业应急响应系统";

/// 系统版本号
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
