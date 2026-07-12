"""Plugin loader and base classes."""

import os
import importlib
from typing import Dict, List, Any, Optional
from abc import ABC, abstractmethod
from ..scanner.engine import Vulnerability


class BasePlugin(ABC):
    """Base class for vulnerability scanner plugins."""
    
    name: str = "base"
    description: str = "Base plugin"
    version: str = "1.0.0"
    
    @abstractmethod
    def run(self, target: str, config: Dict[str, Any]) -> List[Vulnerability]:
        """Run the plugin and return vulnerabilities."""
        pass
    
    def get_info(self) -> Dict[str, str]:
        """Get plugin information."""
        return {
            "name": self.name,
            "description": self.description,
            "version": self.version
        }


class PluginLoader:
    """Load and manage plugins."""
    
    def __init__(self, plugins_dir: str = None):
        if plugins_dir is None:
            plugins_dir = os.path.join(os.path.dirname(__file__), "custom")
        
        self.plugins_dir = plugins_dir
        self.plugins: Dict[str, BasePlugin] = {}
    
    def load_plugins(self) -> List[BasePlugin]:
        """Load all plugins from the plugins directory."""
        loaded = []
        
        if not os.path.exists(self.plugins_dir):
            os.makedirs(self.plugins_dir, exist_ok=True)
            return loaded
        
        for filename in os.listdir(self.plugins_dir):
            if filename.endswith(".py") and not filename.startswith("_"):
                plugin = self._load_plugin(filename)
                if plugin:
                    loaded.append(plugin)
        
        return loaded
    
    def _load_plugin(self, filename: str) -> Optional[BasePlugin]:
        """Load a single plugin file."""
        try:
            module_name = filename[:-3]
            spec = importlib.util.spec_from_file_location(
                module_name,
                os.path.join(self.plugins_dir, filename)
            )
            
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (isinstance(attr, type) and 
                    issubclass(attr, BasePlugin) and 
                    attr is not BasePlugin):
                    
                    plugin_instance = attr()
                    self.plugins[plugin_instance.name] = plugin_instance
                    return plugin_instance
        
        except Exception as e:
            print(f"Error loading plugin {filename}: {e}")
        
        return None
    
    def get_plugin(self, name: str) -> Optional[BasePlugin]:
        """Get a plugin by name."""
        return self.plugins.get(name)
    
    def get_all_plugins(self) -> List[BasePlugin]:
        """Get all loaded plugins."""
        return list(self.plugins.values())
    
    def register_plugin(self, plugin: BasePlugin):
        """Register a plugin instance."""
        self.plugins[plugin.name] = plugin
