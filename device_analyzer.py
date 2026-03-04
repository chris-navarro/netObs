import logging
from scrapli import Scrapli
import re
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

# Initialize logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    # handlers=[
    #     logging.FileHandler("device_analyzer.log"),
    #     logging.StreamHandler()
    # ]
)

console = Console()


@dataclass
class RouteEntry:
    """Represents a route entry from 'show ip route'"""
    prefix: str
    mask: str
    next_hop: str
    metric: str
    via: str
    route_type: str  # Connected, Static, BGP, OSPF, etc.


@dataclass
class BGPRoute:
    """Represents a BGP route entry"""
    prefix: str
    mask: str
    next_hop: str
    as_path: str
    metric: str
    status: str  # Valid or Invalid
    is_valid: bool = False
    is_active: bool = False


@dataclass
class DeviceAnalysis:
    """Overall device analysis result"""
    hostname: str
    protocol_status: Dict[str, bool]  # BGP up/down, OSPF up/down, etc.
    total_routes: int
    bgp_routes: int
    connected_routes: int
    static_routes: int
    route_analysis: Dict[str, Any]
    bgp_analysis: Dict[str, Any]
    recommendations: List[str]
    bgp_valid_routes: int = 0
    bgp_active_routes: int = 0


class DeviceNetworkAnalyzer:
    """
    Network device analyzer using Nornir + Scrapli.
    Analyzes routing table and BGP configuration.
    """

    def __init__(self, hostname: str, host_ip: str, device_os: str, username: str = "admin", password: str = "admin"):
        """
        Initialize the device analyzer.
        
        Args:
            hostname: Device hostname
            host_ip: Device IP address
            device_os: Operating system (ios, eos, etc.)
            username: SSH username
            password: SSH password
        """
        self.hostname = hostname
        # Strip CIDR notation if present (e.g., 192.168.0.80/24 -> 192.168.0.80)
        self.host_ip = host_ip.split('/')[0] if '/' in host_ip else host_ip
        self.device_os = device_os.lower() if device_os else "ios"
        self.username = username
        self.password = password
        
        logging.info(f"Initializing analyzer for {hostname} ({self.host_ip}) running {device_os}")

    def _create_scrapli_connection(self):
        """Create a Scrapli SSH connection."""
        scrapli_init_dict = {
            "host": self.host_ip,
            "auth_username": self.username,
            "auth_password": self.password,
            "platform": self._map_os_to_scrapli_platform(),
            "transport": "paramiko",
            "auth_strict_key": False,
            "ssh_config_file": False,
            "timeout_socket": 30
        }
        
        return Scrapli(**scrapli_init_dict)

    def _map_os_to_scrapli_platform(self) -> str:
        """Map device OS to Scrapli platform."""
        os_mapping = {
            "ios": "cisco_iosxe",
            "iosxe": "cisco_iosxe",
            "iosxr": "cisco_iosxr",
            "nxos": "cisco_nxos",
            "eos": "arista_eos",
            "eosxe": "arista_eos",
            "junos": "juniper_junos"
        }
        return os_mapping.get(self.device_os.lower(), "cisco_iosxe")

    def test_connectivity(self) -> bool:
        """Test SSH connectivity to the device."""
        try:
            logging.info(f"Testing connectivity to {self.hostname}...")
            conn = self._create_scrapli_connection()
            conn.open()
            conn.close()
            
            console.print(f"[green]✓ SSH connection to {self.hostname} ({self.host_ip}) successful[/green]")
            return True
        except Exception as e:
            console.print(f"[red]✗ Failed to connect to {self.hostname}: {e}[/red]")
            logging.error(f"Connectivity test failed: {e}")
            return False

    def analyze_routing_table(self) -> Optional[Dict[str, Any]]:
        """
        Analyze the device's routing table and BGP routes.
        
        Returns:
            Dictionary containing routing analysis
        """
        try:
            logging.info(f"Analyzing routing table for {self.hostname}...")
            
            conn = self._create_scrapli_connection()
            conn.open()
            
            # Send show ip route command
            result = conn.send_command("show ip route")
            route_output = result.result
            
            # Also fetch BGP routes
            bgp_route_output = ""
            try:
                bgp_result = conn.send_command("show bgp ipv4 unicast")
                bgp_route_output = bgp_result.result
            except Exception as e:
                logging.warning(f"Could not fetch BGP routes: {e}")

            # Also fetch static routes from running-config in case some VRF/static-only routes
            # are not visible in 'show ip route' (common on Arista/EOS management VRF)
            config_static_output = ""
            try:
                # Use a portable include command; some platforms accept 'include' or 'begin'
                config_res = conn.send_command("show running-config | include ip route")
                config_static_output = config_res.result
            except Exception as e:
                logging.debug(f"Could not fetch static routes from running-config: {e}")
            
            conn.close()
            
            logging.info(f"Raw routing table output:\n{route_output}")
            logging.info(f"Raw BGP output:\n{bgp_route_output}")
            
            # Parse routing table
            routes = self._parse_routing_table(route_output)

            # Parse static routes from running-config and merge if missing
            config_static_routes = self._parse_static_routes_from_config(config_static_output)
            if config_static_routes:
                # Add any static routes not already present in routes
                existing_prefixes = {(r.prefix, r.mask) for r in routes}
                for s in config_static_routes:
                    if (s.prefix, s.mask) not in existing_prefixes:
                        routes.append(s)
            
            # Parse BGP routes
            bgp_routes = self._parse_bgp_routes(bgp_route_output)
            
            # Analyze routes (combined)
            analysis = self._compute_route_analysis(routes, bgp_routes)
            
            return analysis
        except Exception as e:
            console.print(f"[red]Error analyzing routing table: {e}[/red]")
            logging.error(f"Routing table analysis error: {e}")
            return None

    def analyze_bgp(self) -> Optional[Dict[str, Any]]:
        """
        Analyze BGP configuration and status.
        
        Returns:
            Dictionary containing BGP analysis
        """
        try:
            logging.info(f"Analyzing BGP for {self.hostname}...")
            
            conn = self._create_scrapli_connection()
            conn.open()
            
            # Send BGP commands
            commands = [
                "show bgp summary",
                "show bgp ipv4 unicast",
                "show bgp ipv4 unicast neighbors"
            ]
            
            results = {}
            for cmd in commands:
                try:
                    result = conn.send_command(cmd)
                    results[cmd] = result.result
                    logging.info(f"Command '{cmd}' output:\n{result.result}")
                except Exception as cmd_error:
                    logging.warning(f"Command '{cmd}' failed: {cmd_error}")
                    results[cmd] = None
            
            conn.close()
            
            # Analyze BGP data
            analysis = self._compute_bgp_analysis(results)
            
            return analysis
        except Exception as e:
            console.print(f"[red]Error analyzing BGP: {e}[/red]")
            logging.error(f"BGP analysis error: {e}")
            return None

    def _parse_routing_table(self, output: str) -> List[RouteEntry]:
        """Parse 'show ip route' output - handles multiple formats."""
        routes = []
        
        if not output:
            return routes
        
        # Pattern for various routing table formats
        # Cisco: C    10.0.0.0/24 is directly connected
        # Arista: C    10.0.0.0/24 [0/0] via 10.0.0.1
        patterns = [
            r'^([A-Za-z\*]+)\s+([0-9\.]+)/(\d+)\s+.*via\s+([0-9\.]+)',  # Via format
            r'^([A-Za-z\*]+)\s+([0-9\.]+)/(\d+)\s+is\s+directly\s+connected',  # Connected format
            r'^([A-Za-z\*]+)\s+([0-9\.]+)/(\d+)',  # Generic format
        ]
        
        for line in output.split('\n'):
            line = line.strip()
            if not line or line.startswith('Codes:') or line.startswith('Gateway'):
                continue
            
            for pattern in patterns:
                match = re.match(pattern, line)
                if match:
                    route_type_char = match.group(1)
                    route_types = {
                        'C': 'Connected',
                        'S': 'Static',
                        'O': 'OSPF',
                        'B': 'BGP',
                        'D': 'EIGRP',
                        'R': 'RIP',
                        'i': 'IS-IS'
                    }
                    
                    prefix = match.group(2) if len(match.groups()) >= 2 else "0.0.0.0"
                    mask = match.group(3) if len(match.groups()) >= 3 else "0"
                    next_hop = match.group(4) if len(match.groups()) >= 4 else ""
                    
                    route = RouteEntry(
                        prefix=prefix,
                        mask=mask,
                        next_hop=next_hop,
                        metric="0",
                        via="direct",
                        route_type=route_types.get(route_type_char, 'Unknown')
                    )
                    routes.append(route)
                    break
        
        logging.info(f"Parsed {len(routes)} routes from routing table")
        return routes

    def _parse_static_routes_from_config(self, output: str) -> List[RouteEntry]:
        """Parse static routes from running-config 'ip route' lines."""
        static_routes = []
        if not output:
            return static_routes

        # Match lines like:
        # ip route 0.0.0.0 0.0.0.0 192.168.0.1
        # ip route vrf management 0.0.0.0/0 192.168.0.1
        # ip route 10.0.0.0/8 10.0.0.1
        patterns = [
            r'ip route\s+vrf\s+(\S+)\s+([0-9\.]+)/(\d+)\s+([0-9\.]+)',
            r'ip route\s+([0-9\.]+)/(\d+)\s+([0-9\.]+)',
            r'ip route\s+([0-9\.]+)\s+([0-9\.]+)\s+([0-9\.]+)'
        ]

        for line in output.split('\n'):
            line = line.strip()
            if not line or not line.startswith('ip route'):
                continue

            # Try VRF form first
            m = re.search(r'ip route\s+vrf\s+\S+\s+([0-9\.]+)/(?P<prefixlen>\d+)\s+([0-9\.]+)', line)
            if m:
                prefix = m.group(1)
                mask = m.group('prefixlen')
                next_hop = m.group(3) if m.lastindex and m.lastindex >= 3 else ""
                static_routes.append(RouteEntry(prefix=prefix, mask=mask, next_hop=next_hop, metric="0", via="config", route_type="Static"))
                continue

            # Try prefix/mask
            m2 = re.search(r'ip route\s+([0-9\.]+)/(\d+)\s+([0-9\.]+)', line)
            if m2:
                prefix = m2.group(1)
                mask = m2.group(2)
                next_hop = m2.group(3)
                static_routes.append(RouteEntry(prefix=prefix, mask=mask, next_hop=next_hop, metric="0", via="config", route_type="Static"))
                continue

            # Try space-separated IPv4 + dotted mask + next-hop
            m3 = re.search(r'ip route\s+([0-9\.]+)\s+([0-9\.]+)\s+([0-9\.]+)', line)
            if m3:
                prefix = m3.group(1)
                mask = m3.group(2)
                next_hop = m3.group(3)
                # Convert dotted mask to prefix length if needed
                try:
                    if '.' in mask:
                        octets = [int(x) for x in mask.split('.')]
                        bits = sum(bin(o).count('1') for o in octets)
                        mask_len = str(bits)
                    else:
                        mask_len = mask
                except Exception:
                    mask_len = mask

                static_routes.append(RouteEntry(prefix=prefix, mask=mask_len, next_hop=next_hop, metric="0", via="config", route_type="Static"))

        logging.info(f"Parsed {len(static_routes)} static routes from config")
        return static_routes

    def _parse_bgp_routes(self, bgp_output: str) -> List[BGPRoute]:
        """Parse BGP route entries from 'show bgp ipv4 unicast' output."""
        bgp_routes = []
        
        if not bgp_output:
            return bgp_routes
        
        # Pattern to match BGP route lines capturing leading status flags (*, >)
        # Example lines:
        #  * >      0.0.0.0/0              10.0.102.1            0 ...
        #  *        0.0.0.0/0              10.0.103.2            0 ...
        pattern = r'^\s*([\*>\s]+)\s*([0-9\.]+)/(?P<mask>\d+)\s+([0-9\.\-]+)\s+(\S.*)$'

        for line in bgp_output.split('\n'):
            raw = line
            line = line.rstrip()
            if not line or 'Network' in line or 'Path' in line or '---' in line:
                continue

            m = re.match(pattern, line)
            if not m:
                # Try fallback: lines without flags
                m2 = re.match(r'^\s*([0-9\.]+)/(?P<mask>\d+)\s+([0-9\.\-]+)\s+(\S.*)$', line)
                if not m2:
                    continue
                flags = ''
                prefix = m2.group(1)
                mask = m2.group('mask')
                next_hop = m2.group(3)
                remainder = m2.group(4)
            else:
                flags = m.group(1)
                prefix = m.group(2)
                mask = m.group('mask')
                next_hop = m.group(4)
                remainder = m.group(5)

            is_valid = '*' in flags
            is_active = '>' in flags

            # Attempt to extract metric/as_path from remainder (best-effort)
            metric = '0'
            as_path = ''
            try:
                parts = remainder.split()
                # find first pure numeric token as metric
                for p in parts:
                    if re.match(r'^\d+$', p):
                        metric = p
                        break
                if parts:
                    as_path = parts[-1]
            except Exception:
                pass

            route = BGPRoute(
                prefix=prefix,
                mask=mask,
                next_hop=next_hop if next_hop != '-' else "",
                as_path=as_path,
                metric=metric,
                status="Valid" if is_valid else "Invalid",
                is_valid=is_valid,
                is_active=is_active
            )
            bgp_routes.append(route)
        
        logging.info(f"Parsed {len(bgp_routes)} BGP routes")
        return bgp_routes
        """Parse 'show ip route' output - handles multiple formats."""
        routes = []
        
        if not output:
            return routes
        
        # Pattern for various routing table formats
        # Cisco: C    10.0.0.0/24 is directly connected
        # Arista: C    10.0.0.0/24 [0/0] via 10.0.0.1
        patterns = [
            r'^([A-Za-z\*]+)\s+([0-9\.]+)/(\d+)\s+.*via\s+([0-9\.]+)',  # Via format
            r'^([A-Za-z\*]+)\s+([0-9\.]+)/(\d+)\s+is\s+directly\s+connected',  # Connected format
            r'^([A-Za-z\*]+)\s+([0-9\.]+)/(\d+)',  # Generic format
        ]
        
        for line in output.split('\n'):
            line = line.strip()
            if not line or line.startswith('Codes:') or line.startswith('Gateway'):
                continue
            
            for pattern in patterns:
                match = re.match(pattern, line)
                if match:
                    route_type_char = match.group(1)
                    route_types = {
                        'C': 'Connected',
                        'S': 'Static',
                        'O': 'OSPF',
                        'B': 'BGP',
                        'D': 'EIGRP',
                        'R': 'RIP',
                        'i': 'IS-IS'
                    }
                    
                    prefix = match.group(2) if len(match.groups()) >= 2 else "0.0.0.0"
                    mask = match.group(3) if len(match.groups()) >= 3 else "0"
                    next_hop = match.group(4) if len(match.groups()) >= 4 else ""
                    
                    route = RouteEntry(
                        prefix=prefix,
                        mask=mask,
                        next_hop=next_hop,
                        metric="0",
                        via="direct",
                        route_type=route_types.get(route_type_char, 'Unknown')
                    )
                    routes.append(route)
                    break
        
        logging.info(f"Parsed {len(routes)} routes from routing table")
        return routes

    def _compute_route_analysis(self, routes: List[RouteEntry], bgp_routes: List[BGPRoute] = None) -> Dict[str, Any]:
        """Compute network layer analysis of routing table including BGP routes."""
        if bgp_routes is None:
            bgp_routes = []
        
        analysis = {
            "total_routes": len(routes) + len(bgp_routes),
            "by_type": {},
            "distribution": {},
            "potential_issues": [],
            "recommendations": []
        }
        
        # Count by route type from IP routing table
        type_counts = {}
        for route in routes:
            route_type = route.route_type
            type_counts[route_type] = type_counts.get(route_type, 0) + 1
        
        # Add BGP routes from BGP table
        if bgp_routes:
            type_counts['BGP'] = type_counts.get('BGP', 0) + len(bgp_routes)
        
        analysis["by_type"] = type_counts
        # Add BGP valid/active counts
        analysis["bgp_valid_count"] = sum(1 for r in bgp_routes if getattr(r, 'is_valid', False))
        analysis["bgp_active_count"] = sum(1 for r in bgp_routes if getattr(r, 'is_active', False))
        
        # Analyze distribution
        total = len(routes) + len(bgp_routes)
        if total > 0:
            analysis["distribution"] = {
                "bgp_percentage": (type_counts.get('BGP', 0) / total) * 100,
                "static_percentage": (type_counts.get('Static', 0) / total) * 100,
                "connected_percentage": (type_counts.get('Connected', 0) / total) * 100,
                "dynamic_percentage": ((type_counts.get('OSPF', 0) + type_counts.get('EIGRP', 0)) / total) * 100
            }
        
        # Network layer analysis
        if type_counts.get('BGP', 0) > total * 0.5:
            analysis["recommendations"].append("Heavy reliance on BGP - ensure redundancy and convergence")
        
        if type_counts.get('Static', 0) > total * 0.3:
            analysis["potential_issues"].append("High percentage of static routes - consider dynamic routing")
        
        if type_counts.get('Connected', 0) == 0 and total > 0:
            analysis["potential_issues"].append("No connected routes detected - verify interface status")
        
        if len(bgp_routes) > 0:
            analysis["recommendations"].append(f"BGP is actively advertising {len(bgp_routes)} routes")
        
        return analysis

    def _compute_bgp_analysis(self, results: Dict[str, Optional[str]]) -> Dict[str, Any]:
        """Compute Network layer analysis of BGP."""
        analysis = {
            "status": "Unknown",
            "peers": 0,
            "established_peers": 0,
            "advertised_routes": 0,
            "received_routes": 0,
            "potential_issues": [],
            "recommendations": []
        }
        
        bgp_summary = results.get("show bgp summary")
        if bgp_summary and "Neighbor" in bgp_summary:
            analysis["status"] = "Active"
            
            # Count peers (simplified) - match lines that start with IP address
            peer_lines = [l for l in bgp_summary.split('\n') if re.match(r'^\d+\.\d+\.\d+\.\d+', l.strip())]
            analysis["peers"] = len(peer_lines)
            
            # Count established
            analysis["established_peers"] = len([l for l in peer_lines if 'Established' in l or 'established' in l.lower()])
            
            if analysis["peers"] > analysis["established_peers"] and analysis["peers"] > 0:
                analysis["potential_issues"].append(
                    f"BGP peers not fully established: {analysis['established_peers']}/{analysis['peers']}"
                )
                analysis["recommendations"].append("Review BGP neighbor configurations and routing policies")
        else:
            analysis["status"] = "Not Configured"
            analysis["recommendations"].append("BGP not configured on this device")
        
        return analysis

    def run_full_analysis(self) -> DeviceAnalysis:
        """Run complete network analysis on the device."""
        console.print(Panel(f"[bold cyan]Analyzing Device: {self.hostname}[/bold cyan]"))
        
        # Test connectivity first
        if not self.test_connectivity():
            console.print("[red]Failed to connect to device[/red]")
            return None
        
        # Get protocol status
        protocol_status = {"SSH": True}
        
        # Analyze routing
        route_analysis = self.analyze_routing_table()
        protocol_status["Routing"] = route_analysis is not None
        
        # Analyze BGP
        bgp_analysis = self.analyze_bgp()
        protocol_status["BGP"] = bgp_analysis is not None
        
        # Compile recommendations
        recommendations = []
        if route_analysis and "recommendations" in route_analysis:
            recommendations.extend(route_analysis["recommendations"])
        if bgp_analysis and "recommendations" in bgp_analysis:
            recommendations.extend(bgp_analysis["recommendations"])
        
        analysis = DeviceAnalysis(
            hostname=self.hostname,
            protocol_status=protocol_status,
            total_routes=route_analysis.get("total_routes", 0) if route_analysis else 0,
            bgp_routes=route_analysis.get("by_type", {}).get("BGP", 0) if route_analysis else 0,
            connected_routes=route_analysis.get("by_type", {}).get("Connected", 0) if route_analysis else 0,
            static_routes=route_analysis.get("by_type", {}).get("Static", 0) if route_analysis else 0,
            bgp_valid_routes=route_analysis.get("bgp_valid_count", 0) if route_analysis else 0,
            bgp_active_routes=route_analysis.get("bgp_active_count", 0) if route_analysis else 0,
            route_analysis=route_analysis or {},
            bgp_analysis=bgp_analysis or {},
            recommendations=recommendations
        )
        
        self._display_analysis(analysis)
        return analysis

    def _display_analysis(self, analysis: DeviceAnalysis):
        """Display analysis results in formatted tables."""
        
        # Protocol Status Table
        status_table = Table(title="Protocol Status")
        status_table.add_column("Protocol", style="cyan")
        status_table.add_column("Status", style="magenta")
        
        for protocol, status in analysis.protocol_status.items():
            status_str = "[green]✓ Up[/green]" if status else "[red]✗ Down[/red]"
            status_table.add_row(protocol, status_str)
        
        console.print(status_table)
        # Note: Routing summary, BGP details, and recommendations are displayed by
        # the top-level `main_advanced.py` as part of the comprehensive summary.
        # To avoid duplicate output in the terminal, this method intentionally
        # keeps the per-device display minimal (protocol status only).

    def export_analysis(self, analysis: DeviceAnalysis, format: str = "json") -> str:
        """Export analysis to file."""
        import json
        
        filename = f"data/{self.hostname}_analysis.{format}"
        
        if format == "json":
            with open(filename, 'w') as f:
                json.dump(asdict(analysis), f, indent=2)
        
        console.print(f"[green]Analysis exported to {filename}[/green]")
        return filename
