"""
Path management utilities for cross-platform compatibility.
"""

import os
import json
from pathlib import Path
from typing import Optional, Dict, Any

class PathManager:
    """Manages file paths in a cross-platform way."""
    
    def __init__(self, config_file: str = "config.json"):
        self.config_file = config_file
        self.config = self._load_config()
        self.project_root = self._find_project_root()
        
    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from JSON file."""
        try:
            if os.path.exists(self.config_file):
                with open(self.config_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
        except Exception as e:
            print(f"Warning: Could not load config file: {e}")
        
        # Default configuration
        return {
            "data_directory": "data",
            "cve_index_file": "data/cve_index.json",
            "capec_file": "data/capec_list.xml",
            "output_directory": "output",
            "log_level": "INFO"
        }
    
    def _find_project_root(self) -> Path:
        """Find the project root directory."""
        current_dir = Path.cwd()
        
        # Look for project markers
        markers = ['config.json', 'requirements.txt', 'src', 'data']
        
        # Walk up the directory tree
        for path in [current_dir] + list(current_dir.parents):
            if all((path / marker).exists() for marker in markers):
                return path
        
        # Fallback to current directory
        return current_dir
    
    def get_data_dir(self) -> Path:
        """Get the data directory path."""
        data_dir = self.project_root / self.config.get("data_directory", "data")
        data_dir.mkdir(exist_ok=True)
        return data_dir
    
    def get_cve_index_path(self) -> Path:
        """Get the CVE index file path."""
        return self.project_root / self.config.get("cve_index_file", "data/cve_index.json")
    
    def get_capec_file_path(self) -> Path:
        """Get the CAPEC file path."""
        return self.project_root / self.config.get("capec_file", "data/capec_list.xml")
    
    def get_output_dir(self) -> Path:
        """Get the output directory path."""
        output_dir = self.project_root / self.config.get("output_directory", "output")
        output_dir.mkdir(exist_ok=True)
        return output_dir
    
    def get_absolute_path(self, relative_path: str) -> Path:
        """Convert relative path to absolute path."""
        if os.path.isabs(relative_path):
            return Path(relative_path)
        return self.project_root / relative_path
    
    def ensure_dir_exists(self, path: Path) -> None:
        """Ensure directory exists, create if not."""
        path.mkdir(parents=True, exist_ok=True)
    
    def get_config_value(self, key: str, default: Any = None) -> Any:
        """Get configuration value."""
        return self.config.get(key, default)

# Global path manager instance
path_manager = PathManager()


