"""
Consolidated core functionality for configuration and version utilities.
"""

from packaging import version
from packaging.specifiers import SpecifierSet
from typing import List, Optional
import re

# Configuration Class
class Config:
    """Configuration class for the application."""
    
    # Components to skip during analysis
    skip_components = {
        'setuptools',
        'wheel',
        'distutils',
        'pkg_resources'
    }

# Global config instance
config = Config()

# Version Utilities Class
class VersionUtils:
    """Utilities for version comparison and parsing."""
    
    @staticmethod
    def parse_version_range(version_range: str) -> Optional[SpecifierSet]:
        """
        Parse version range string into a SpecifierSet.
        Handles various version range formats:
        - "2.4.0 through 2.4.17"
        - "2.4.0-2.4.17"
        - "2.4.0 to 2.4.17"
        - "2.4.0 and earlier"
        - "2.4.0 and later"
        """
        if not version_range:
            return None

        # Clean up the version range string
        version_range = version_range.lower().strip()
        
        # Handle "through" format
        if "through" in version_range:
            start, end = version_range.split("through")
            return SpecifierSet(f">={start.strip()} <= {end.strip()}")
        
        # Handle "to" format
        elif "to" in version_range:
            start, end = version_range.split("to")
            return SpecifierSet(f">={start.strip()} <= {end.strip()}")
        
        # Handle hyphen format
        elif "-" in version_range:
            start, end = version_range.split("-")
            return SpecifierSet(f">={start.strip()} <= {end.strip()}")
        
        # Handle "and earlier" format
        elif "and earlier" in version_range:
            ver = version_range.replace("and earlier", "").strip()
            return SpecifierSet(f"<={ver}")
        
        # Handle "and later" format
        elif "and later" in version_range:
            ver = version_range.replace("and later", "").strip()
            return SpecifierSet(f">={ver}")
        
        # Handle single version
        else:
            try:
                # Try to parse as a single version
                ver = version.parse(version_range)
                return SpecifierSet(f"=={ver}")
            except:
                return None
    
    @staticmethod
    def is_version_affected(component_version: str, affected_versions: List[str]) -> bool:
        """
        Check if a component version is affected by a vulnerability.
        Uses semantic versioning for accurate version comparison.
        """
        try:
            comp_ver = version.parse(component_version)
        except:
            print(f"Warning: Could not parse component version: {component_version}")
            return False

        for version_range in affected_versions:
            spec_set = VersionUtils.parse_version_range(version_range)
            if spec_set and comp_ver in spec_set:
                return True
        return False
    
    @staticmethod
    def extract_affected_versions(description: str) -> List[str]:
        """
        Extract affected versions from a description string.
        Handles various formats of version information.
        """
        affected_versions = []
        
        version_patterns = [
            r'(\d+\.\d+\.\d+)\s+through\s+(\d+\.\d+\.\d+)',
            r'(\d+\.\d+\.\d+)\s+to\s+(\d+\.\d+\.\d+)',
            r'(\d+\.\d+\.\d+)\s+and\s+earlier',
            r'(\d+\.\d+\.\d+)\s+and\s+later',
            r'(\d+\.\d+\.\d+)\s*-\s*(\d+\.\d+\.\d+)'
        ]
        
        for pattern in version_patterns:
            matches = re.finditer(pattern, description, re.IGNORECASE)
            for match in matches:
                if len(match.groups()) == 2:
                    affected_versions.append(f"{match.group(1)} through {match.group(2)}")
                else:
                    affected_versions.append(match.group(0))
        
        return affected_versions

# Global version utilities instance
version_utils = VersionUtils()
