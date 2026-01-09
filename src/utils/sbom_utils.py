import json
import subprocess
from typing import Dict, List, Any, Optional
import os

class SBOMUtils:
    """Utilities for handling SBOM operations."""
    
    @staticmethod
    def generate_sbom(target_path: str, output_file: str = None) -> str:
        """
        Generate a Software Bill of Materials (SBOM) using Syft.
        
        Args:
            target_path: Path to the target directory or file
            output_file: Optional output file path
            
        Returns:
            Path to the generated SBOM file
        """
        if output_file is None:
            output_file = "sbom.json"
        
        try:
            # Run Syft to generate SBOM
            subprocess.run([
                'syft',
                target_path,
                '-o', 'cyclonedx-json',
                '-q'
            ], check=True, capture_output=True)
            
            # Convert to our format
            with open('sbom.cdx.json', 'r') as f:
                sbom_data = json.load(f)
            
            # Process components
            components = []
            for component in sbom_data.get('components', []):
                processed_component = {
                    'name': component.get('name', ''),
                    'version': component.get('version', ''),
                    'type': component.get('type', ''),
                    'purl': component.get('purl', ''),
                    'metadata': {
                        'description': component.get('description', ''),
                        'licenses': [lic.get('name') for lic in component.get('licenses', [])],
                        'properties': {
                            prop.get('name'): prop.get('value')
                            for prop in component.get('properties', [])
                        }
                    }
                }
                components.append(processed_component)
            
            # Save processed SBOM
            processed_sbom = {
                'metadata': {
                    'timestamp': sbom_data.get('metadata', {}).get('timestamp', ''),
                    'tools': sbom_data.get('metadata', {}).get('tools', []),
                    'component': sbom_data.get('metadata', {}).get('component', {})
                },
                'components': components
            }
            
            with open(output_file, 'w') as f:
                json.dump(processed_sbom, f, indent=2)
            
            # Clean up temporary file
            if os.path.exists('sbom.cdx.json'):
                os.remove('sbom.cdx.json')
            
            return output_file
            
        except subprocess.CalledProcessError as e:
            print(f"Error generating SBOM: {e.stderr.decode()}")
            raise
        except Exception as e:
            print(f"Error processing SBOM: {str(e)}")
            raise
    
    @staticmethod
    def load_sbom(sbom_file: str) -> Dict[str, Any]:
        """
        Load and validate a SBOM file.
        
        Args:
            sbom_file: Path to the SBOM file
            
        Returns:
            Dictionary containing SBOM data
        """
        try:
            with open(sbom_file, 'r') as f:
                sbom_data = json.load(f)
            
            # Validate required fields
            if 'components' not in sbom_data:
                raise ValueError("SBOM file missing 'components' field")
            
            return sbom_data
            
        except FileNotFoundError:
            raise FileNotFoundError(f"SBOM file not found: {sbom_file}")
        except json.JSONDecodeError:
            raise ValueError(f"Invalid JSON in SBOM file: {sbom_file}")
        except Exception as e:
            raise Exception(f"Error loading SBOM: {str(e)}")
    
    @staticmethod
    def filter_components(sbom_data: Dict[str, Any], 
                         component_type: Optional[str] = None,
                         min_severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Filter components from SBOM data.
        
        Args:
            sbom_data: Dictionary containing SBOM data
            component_type: Optional component type to filter by
            min_severity: Optional minimum severity level to filter by
            
        Returns:
            List of filtered components
        """
        components = sbom_data.get('components', [])
        
        if component_type:
            components = [
                comp for comp in components
                if comp.get('type') == component_type
            ]
        
        if min_severity:
            severity_levels = {
                'Critical': 4,
                'High': 3,
                'Medium': 2,
                'Low': 1,
                'Minimal': 0
            }
            min_level = severity_levels.get(min_severity, 0)
            
            components = [
                comp for comp in components
                if severity_levels.get(comp.get('risk', {}).get('risk_level', 'Minimal'), 0) >= min_level
            ]
        
        return components

# Global SBOM utilities instance
sbom_utils = SBOMUtils() 