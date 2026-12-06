pub mod registry;

use crate::plugins::registry::PluginRegistry;
use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[async_trait]
pub trait Plugin: Send + Sync {
    fn plugin_info(&self) -> PluginInfo;
    async fn initialize(&mut self, config: &PluginConfig) -> Result<()>;
    async fn execute(&mut self, context: &PluginContext) -> Result<PluginResult>;
    async fn cleanup(&mut self) -> Result<()>;
}

#[derive(Debug, Clone, Serialize, Deserialize, Hash, PartialEq, Eq)]
pub struct PluginInfo {
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub plugin_type: PluginType,
    pub dependencies: Vec<String>,
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Hash, PartialEq, Eq)]
pub enum PluginType {
    Detector,
    Processor,
    Output,
    Filter,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginConfig {
    pub enabled: bool,
    pub settings: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginContext {
    pub url: Option<String>,
    pub content: Option<String>,
    pub metadata: HashMap<String, String>,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginResult {
    pub success: bool,
    pub data: Option<serde_json::Value>,
    pub error: Option<String>,
    pub metadata: HashMap<String, String>,
}

pub struct PluginManager {
    plugins: HashMap<String, Box<dyn Plugin>>,
    registry: PluginRegistry,
}

impl std::fmt::Debug for PluginManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginManager")
            .field("plugin_count", &self.plugins.len())
            .field("registry", &self.registry)
            .finish_non_exhaustive()
    }
}

impl PluginManager {
    pub fn new() -> Self {
        Self {
            plugins: HashMap::new(),
            registry: PluginRegistry::new(),
        }
    }

    /// Register an in-process plugin. Dynamic `.so` loading is intentionally
    /// absent: the old FFI path required unsafe code and an unstable trait
    /// object ABI. Callers link plugins as normal Rust code instead.
    pub fn register(&mut self, plugin: Box<dyn Plugin>) -> Result<()> {
        let info = plugin.plugin_info();
        if info.name.trim().is_empty() {
            anyhow::bail!("plugin name cannot be empty");
        }
        if self.plugins.contains_key(&info.name) {
            anyhow::bail!("plugin '{}' is already registered", info.name);
        }
        let name = info.name.clone();
        self.registry.register_plugin(info);
        self.plugins.insert(name, plugin);
        Ok(())
    }

    pub async fn execute_plugin(
        &mut self,
        name: &str,
        context: &PluginContext,
    ) -> Result<PluginResult> {
        if let Some(plugin) = self.plugins.get_mut(name) {
            plugin.execute(context).await
        } else {
            Err(anyhow::anyhow!("Plugin '{}' not found", name))
        }
    }

    pub fn get_plugin_info(&self, name: &str) -> Option<&PluginInfo> {
        self.registry.get_plugin_info(name)
    }

    pub fn list_plugins(&self) -> Vec<&PluginInfo> {
        self.registry.list_plugins()
    }

    pub async fn initialize_all(&mut self, config: &HashMap<String, PluginConfig>) -> Result<()> {
        for (name, plugin) in &mut self.plugins {
            if let Some(plugin_config) = config.get(name) {
                if plugin_config.enabled {
                    plugin.initialize(plugin_config).await?;
                }
            }
        }
        Ok(())
    }

    pub async fn cleanup_all(&mut self) -> Result<()> {
        for plugin in self.plugins.values_mut() {
            plugin.cleanup().await?;
        }
        Ok(())
    }
}
