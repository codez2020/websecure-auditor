import importlib
import inspect
import logging
import os
import sys
import pkgutil
from pathlib import Path

from plugins.base import BasePlugin

logger = logging.getLogger(__name__)

PLUGIN_MODULES = [
    "plugins.xss_scanner",
    "plugins.ssl_scanner",
    "plugins.sqli_scanner",
    "plugins.security_headers",
    "plugins.port_scanner",
    "plugins.fingerprint",
    "plugins.directory_enum",
    "plugins.csp_analyzer",
    "plugins.cors_scanner",
    "plugins.cookie_scanner",
]

class PluginManager:
    def __init__(self, config: dict = None):
        self.config = config or {}
        self.plugins = {}
        self._discover()

    def _discover(self):
        if getattr(sys, 'frozen', False):
            self._discover_frozen()
        else:
            self._discover_normal()

    def _discover_normal(self):
        import plugins
        pkg_dir = Path(plugins.__file__).parent
        for importer, modname, ispkg in pkgutil.iter_modules([str(pkg_dir)]):
            if ispkg or modname == "base" or modname == "__init__":
                continue
            self._load_plugin(f"plugins.{modname}")

    def _discover_frozen(self):
        for modname in PLUGIN_MODULES:
            self._load_plugin(modname)

    def _load_plugin(self, modname):
        try:
            module = importlib.import_module(modname)
            for name, obj in inspect.getmembers(module, inspect.isclass):
                if (issubclass(obj, BasePlugin)
                        and not inspect.isabstract(obj)):
                    instance = obj(self.config)
                    self.plugins[instance.name] = instance
                    logger.info(f"Loaded plugin: {instance.name} v{instance.version}")
        except Exception as e:
            logger.warning(f"Failed to load plugin {modname}: {e}")

    def get_plugin(self, name: str) -> BasePlugin:
        return self.plugins.get(name)

    def get_plugins_by_category(self, category: str) -> list:
        return [p for p in self.plugins.values() if p.category == category]

    def list_plugins(self) -> list:
        return [
            {
                "name": p.name,
                "description": p.description,
                "version": p.version,
                "category": p.category,
                "requires_network": p.requires_network,
            }
            for p in self.plugins.values()
        ]

    def scan_with(self, plugin_names: list, target: str, scan_id: str = "", **kwargs):
        results = []
        for name in plugin_names:
            plugin = self.get_plugin(name)
            if plugin:
                result = plugin.scan(target, scan_id=scan_id, **kwargs)
                results.append(result)
        return results

    def scan_all(self, target: str, scan_id: str = "", **kwargs):
        results = []
        disabled = set(self.config.get("plugins_disabled", []))
        for name, plugin in self.plugins.items():
            if name in disabled:
                continue
            if self.config.get("plugins_enabled") and name not in self.config["plugins_enabled"]:
                continue
            result = plugin.scan(target, scan_id=scan_id, **kwargs)
            results.append(result)
        return results
