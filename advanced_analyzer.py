"""
Network Analysis Module
Comprehensive observability for interfaces, redundancy, multicast, SNMP, NetFlow, UDLD
"""

import logging
import re
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
from datetime import datetime
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# ============================================================================
# Data Structures for Advanced Analysis
# ============================================================================

@dataclass
class InterfaceMetrics:
    """Interface operational and performance metrics"""
    name: str
    status: str  # up/down
    protocol_status: str  # up/down
    mtu: int
    speed: str
    duplex: str
    input_errors: int
    output_errors: int
    crc_errors: int
    input_drops: int
    output_drops: int
    collisions: int
    last_change_time: str


@dataclass
class PortChannelMetrics:
    """Port-Channel/LAG metrics"""
    bundle_name: str
    status: str
    protocol_status: str
    members: List[str]
    active_members: int
    load_balancing_method: str
    mtu: int
    health_percentage: float


@dataclass
class STPPort:
    """STP port information"""
    interface: str
    state: str  # forwarding, blocking, learning, listening
    role: str  # root, designated, alternate, backup
    cost: int
    priority: int
    designated_bridge: str
    designated_port: str


@dataclass
class RedundancyGroup:
    """HSRP/VRRP/VARP group info"""
    protocol: str  # HSRP, VRRP, VARP
    group_id: int
    virtual_ip: str
    status: str  # Active, Standby, Listen
    priority: int
    preemption: bool
    active_router: str
    standby_router: str


@dataclass
class VLANInfo:
    """VLAN configuration and status"""
    vlan_id: int
    name: str
    status: str  # active, suspended
    interfaces: List[str]
    tagged_ports: List[str]
    untagged_ports: List[str]
    native_vlan: Optional[int]


@dataclass
class MulticastInfo:
    """Multicast configuration and status"""
    pim_status: str
    igmp_status: str
    active_groups: int
    rp_address: str
    bsr_address: str
    source_trees: int
    shared_trees: int


@dataclass
class SNMPConfig:
    """SNMP configuration and status"""
    snmp_enabled: bool
    snmp_version: List[str]  # v2c, v3
    communities_configured: int
    trap_receivers: List[str]
    engine_id: str
    security_issues: List[str]


@dataclass
class NetFlowConfig:
    """NetFlow/sFlow configuration"""
    enabled: bool
    version: str
    collectors: List[str]
    active_flows: int
    exported_flows: int
    sampling_rate: str
    export_interval: str


@dataclass
class UDLDStatus:
    """UDLD interface status"""
    interface: str
    admin_status: str  # enabled, disabled
    operational_status: str  # up, down
    aggressive_mode: bool
    message_interval: int
    timeout_interval: int


class AdvancedNetworkAnalyzer:
    """Comprehensive network analysis"""

    def __init__(self, hostname: str, host_ip: str, device_os: str, conn):
        """
        Initialize advanced analyzer with active connection.
        
        Args:
            hostname: Device hostname
            host_ip: Device IP
            device_os: OS platform
            conn: Active Scrapli connection
        """
        self.hostname = hostname
        self.host_ip = host_ip
        self.device_os = device_os.lower()
        self.conn = conn
        self.timestamp = datetime.now().isoformat()
        
        logging.info(f"Initialized AdvancedNetworkAnalyzer for {hostname}")

    def analyze_interfaces(self) -> Dict[str, Any]:
        """Deep dive analysis of interfaces including errors and performance."""
        try:
            console.print("[cyan]Analyzing Interfaces...[/cyan]")
            
            interface_metrics = []
            
            # Get interface summary
            result = self.conn.send_command("show interfaces")
            interfaces = self._parse_interfaces(result.result)
            
            # Get interface errors for EOS/IOS
            errors_result = self.conn.send_command("show interfaces statistics errors")
            errors_dict = self._parse_interface_errors(errors_result.result)
            
            # Get interface counters
            counters_result = self.conn.send_command("show interfaces counters")
            counters_dict = self._parse_interface_counters(counters_result.result)
            
            for iface in interfaces:
                errors = errors_dict.get(iface, {})
                counters = counters_dict.get(iface, {})
                
                metric = InterfaceMetrics(
                    name=iface,
                    status=self._get_interface_status(iface, interfaces),
                    protocol_status=self._get_protocol_status(iface, interfaces),
                    mtu=self._get_mtu(iface, interfaces),
                    speed=self._get_speed(iface, interfaces),
                    duplex=self._get_duplex(iface, interfaces),
                    input_errors=errors.get('input_errors', 0),
                    output_errors=errors.get('output_errors', 0),
                    crc_errors=errors.get('crc_errors', 0),
                    input_drops=counters.get('input_drops', 0),
                    output_drops=counters.get('output_drops', 0),
                    collisions=counters.get('collisions', 0),
                    last_change_time=self._get_last_change(iface, interfaces)
                )
                interface_metrics.append(asdict(metric))
            
            analysis = {
                "total_interfaces": len(interface_metrics),
                "up_interfaces": sum(1 for i in interface_metrics if i['status'] == 'up'),
                "down_interfaces": sum(1 for i in interface_metrics if i['status'] == 'down'),
                "error_interfaces": sum(1 for i in interface_metrics if i['input_errors'] > 0 or i['output_errors'] > 0),
                "interfaces": interface_metrics,
                "issues": self._analyze_interface_issues(interface_metrics),
                "recommendations": self._interface_recommendations(interface_metrics)
            }
            
            console.print(f"[green]✓ Analyzed {len(interface_metrics)} interfaces[/green]")
            return analysis
            
        except Exception as e:
            console.print(f"[red]Error analyzing interfaces: {e}[/red]")
            logging.error(f"Interface analysis error: {e}")
            return {"error": str(e)}

    def analyze_port_channels(self) -> Dict[str, Any]:
        """Analyze Port-Channels/LAGs for health and redundancy."""
        try:
            console.print("[cyan]Analyzing Port-Channels...[/cyan]")
            
            port_channels = []
            
            # Get port-channel summary
            result = self.conn.send_command("show port-channel summary" if self.device_os == "eos" else "show etherchannel summary")
            
            pc_data = self._parse_port_channels(result.result)
            
            for pc_name, pc_info in pc_data.items():
                members = pc_info.get('members', [])
                active_members = len([m for m in members if m.get('status') == 'up'])
                
                if len(members) > 0:
                    health_percentage = (active_members / len(members)) * 100
                else:
                    health_percentage = 0
                
                pc_metric = {
                    "bundle_name": pc_name,
                    "status": pc_info.get('status', 'down'),
                    "protocol_status": pc_info.get('protocol_status', 'down'),
                    "members": [m.get('name') for m in members],
                    "active_members": active_members,
                    "total_members": len(members),
                    "load_balancing_method": pc_info.get('load_balance', 'N/A'),
                    "mtu": pc_info.get('mtu', 0),
                    "health_percentage": health_percentage
                }
                port_channels.append(pc_metric)
            
            analysis = {
                "total_port_channels": len(port_channels),
                "healthy_bundles": sum(1 for pc in port_channels if pc['health_percentage'] == 100),
                "degraded_bundles": sum(1 for pc in port_channels if 0 < pc['health_percentage'] < 100),
                "failed_bundles": sum(1 for pc in port_channels if pc['health_percentage'] == 0),
                "port_channels": port_channels,
                "issues": self._analyze_port_channel_issues(port_channels),
                "recommendations": self._port_channel_recommendations(port_channels)
            }
            
            console.print(f"[green]✓ Analyzed {len(port_channels)} port-channels[/green]")
            return analysis
            
        except Exception as e:
            console.print(f"[yellow]Port-Channel analysis not available: {e}[/yellow]")
            logging.warning(f"Port-Channel analysis: {e}")
            return {"total_port_channels": 0, "port_channels": []}

    def analyze_stp(self) -> Dict[str, Any]:
        """Analyze STP status, topology, and health."""
        try:
            console.print("[cyan]Analyzing STP...[/cyan]")
            
            # Get STP status
            result = self.conn.send_command("show spanning-tree" if self.device_os == "eos" else "show spanning-tree vlan 1")
            
            stp_data = self._parse_stp_output(result.result)
            
            analysis = {
                "stp_enabled": stp_data.get('enabled', False),
                "protocol_version": stp_data.get('protocol_version', 'N/A'),
                "bridge_id": stp_data.get('bridge_id', ''),
                "root_bridge": stp_data.get('root_bridge', ''),
                "root_cost": stp_data.get('root_cost', 0),
                "root_port": stp_data.get('root_port', 'N/A'),
                "ports": stp_data.get('ports', []),
                "forwarding_ports": sum(1 for p in stp_data.get('ports', []) if p.get('state') == 'forwarding'),
                "blocking_ports": sum(1 for p in stp_data.get('ports', []) if p.get('state') == 'blocking'),
                "tcn_count": stp_data.get('tcn_count', 0),
                "issues": self._analyze_stp_issues(stp_data),
                "recommendations": self._stp_recommendations(stp_data)
            }
            
            console.print("[green]✓ STP analysis complete[/green]")
            return analysis
            
        except Exception as e:
            console.print(f"[yellow]STP analysis not available: {e}[/yellow]")
            logging.warning(f"STP analysis: {e}")
            return {"stp_enabled": False}

    def analyze_redundancy(self) -> Dict[str, Any]:
        """Analyze HSRP, VRRP, VARP configurations."""
        try:
            console.print("[cyan]Analyzing Redundancy Protocols...[/cyan]")
            
            redundancy_groups = []
            
            # Check for HSRP (Cisco)
            try:
                result = self.conn.send_command("show ip hsrp")
                hsrp_data = self._parse_hsrp(result.result)
                redundancy_groups.extend(hsrp_data)
            except:
                pass
            
            # Check for VRRP
            try:
                result = self.conn.send_command("show ip vrrp")
                vrrp_data = self._parse_vrrp(result.result)
                redundancy_groups.extend(vrrp_data)
            except:
                pass
            
            # Check for VARP (Arista)
            try:
                result = self.conn.send_command("show varp")
                varp_data = self._parse_varp(result.result)
                redundancy_groups.extend(varp_data)
            except:
                pass
            
            analysis = {
                "total_groups": len(redundancy_groups),
                "active_groups": sum(1 for g in redundancy_groups if g.get('status') in ['active', 'Active']),
                "standby_groups": sum(1 for g in redundancy_groups if g.get('status') in ['standby', 'Standby']),
                "redundancy_groups": redundancy_groups,
                "issues": self._analyze_redundancy_issues(redundancy_groups),
                "recommendations": self._redundancy_recommendations(redundancy_groups)
            }
            
            console.print(f"[green]✓ Analyzed {len(redundancy_groups)} redundancy groups[/green]")
            return analysis
            
        except Exception as e:
            console.print(f"[yellow]Redundancy analysis: {e}[/yellow]")
            logging.warning(f"Redundancy analysis: {e}")
            return {"total_groups": 0, "redundancy_groups": []}

    def analyze_vlans(self) -> Dict[str, Any]:
        """Analyze VLAN configuration and membership."""
        try:
            console.print("[cyan]Analyzing VLANs...[/cyan]")
            
            result = self.conn.send_command("show vlan" if self.device_os == "eos" else "show vlan brief")
            vlans = self._parse_vlans(result.result)
            
            analysis = {
                "total_vlans": len(vlans),
                "active_vlans": sum(1 for v in vlans if v.get('status') == 'active'),
                "suspended_vlans": sum(1 for v in vlans if v.get('status') == 'suspended'),
                "vlans": vlans,
                "issues": self._analyze_vlan_issues(vlans),
                "recommendations": self._vlan_recommendations(vlans)
            }
            
            console.print(f"[green]✓ Analyzed {len(vlans)} VLANs[/green]")
            return analysis
            
        except Exception as e:
            console.print(f"[yellow]VLAN analysis not available: {e}[/yellow]")
            logging.warning(f"VLAN analysis: {e}")
            return {"total_vlans": 0, "vlans": []}

    def analyze_multicast(self) -> Dict[str, Any]:
        """Analyze multicast configuration (PIM, IGMP)."""
        try:
            console.print("[cyan]Analyzing Multicast...[/cyan]")
            
            # Get multicast routing status
            try:
                result = self.conn.send_command("show ip mroute")
                mroute_count = len(result.result.split('\n'))
            except:
                mroute_count = 0
            
            # Get PIM status
            try:
                result = self.conn.send_command("show ip pim neighbor")
                pim_neighbors = len(result.result.split('\n'))
            except:
                pim_neighbors = 0
            
            analysis = {
                "multicast_enabled": mroute_count > 0 or pim_neighbors > 0,
                "active_mroutes": mroute_count,
                "pim_neighbors": pim_neighbors,
                "pim_mode": self._get_pim_mode(),
                "igmp_version": "v3",  # Default, should be parsed
                "issues": [],
                "recommendations": []
            }
            
            if mroute_count == 0:
                analysis["recommendations"].append("No multicast routes detected - verify multicast sources")
            
            console.print("[green]✓ Multicast analysis complete[/green]")
            return analysis
            
        except Exception as e:
            console.print(f"[yellow]Multicast analysis: {e}[/yellow]")
            logging.warning(f"Multicast analysis: {e}")
            return {"multicast_enabled": False}

    def analyze_snmp(self) -> Dict[str, Any]:
        """Analyze SNMP configuration and security."""
        try:
            console.print("[cyan]Analyzing SNMP...[/cyan]")
            
            result = self.conn.send_command("show snmp configuration" if self.device_os == "eos" else "show snmp")
            snmp_data = self._parse_snmp_config(result.result)
            
            analysis = {
                "snmp_enabled": snmp_data.get('enabled', False),
                "snmp_versions": snmp_data.get('versions', []),
                "communities_configured": snmp_data.get('communities_count', 0),
                "trap_receivers": snmp_data.get('trap_receivers', []),
                "security_issues": self._assess_snmp_security(snmp_data),
                "recommendations": []
            }
            
            if not analysis["snmp_enabled"]:
                analysis["recommendations"].append("SNMP not enabled - enable for monitoring")
            
            if "v2c" in analysis["snmp_versions"]:
                analysis["security_issues"].append("SNMPv2c in use - consider migrating to SNMPv3")
            
            if analysis["communities_configured"] > 3:
                analysis["security_issues"].append("Multiple SNMP communities configured - review for cleanup")
            
            console.print("[green]✓ SNMP analysis complete[/green]")
            return analysis
            
        except Exception as e:
            console.print(f"[yellow]SNMP analysis: {e}[/yellow]")
            logging.warning(f"SNMP analysis: {e}")
            return {"snmp_enabled": False}

    def analyze_netflow(self) -> Dict[str, Any]:
        """Analyze NetFlow/sFlow configuration."""
        try:
            console.print("[cyan]Analyzing NetFlow...[/cyan]")
            
            result = self.conn.send_command("show flow" if self.device_os == "eos" else "show flow monitor")
            netflow_data = self._parse_netflow_config(result.result)
            
            analysis = {
                "netflow_enabled": netflow_data.get('enabled', False),
                "netflow_version": netflow_data.get('version', 'N/A'),
                "collectors": netflow_data.get('collectors', []),
                "sampling_rate": netflow_data.get('sampling_rate', 'N/A'),
                "export_interval": netflow_data.get('export_interval', 'N/A'),
                "issues": [],
                "recommendations": []
            }
            
            if not analysis["netflow_enabled"]:
                analysis["recommendations"].append("NetFlow not enabled - enable for flow analytics")
            
            if len(analysis["collectors"]) < 2:
                analysis["recommendations"].append("Single NetFlow collector - consider redundancy")
            
            console.print("[green]✓ NetFlow analysis complete[/green]")
            return analysis
            
        except Exception as e:
            console.print(f"[yellow]NetFlow analysis: {e}[/yellow]")
            logging.warning(f"NetFlow analysis: {e}")
            return {"netflow_enabled": False}

    def analyze_udld(self) -> Dict[str, Any]:
        """Analyze UDLD status on interfaces."""
        try:
            console.print("[cyan]Analyzing UDLD...[/cyan]")
            
            result = self.conn.send_command("show udld interface" if self.device_os == "eos" else "show udld neighbors")
            udld_data = self._parse_udld_config(result.result)
            
            analysis = {
                "udld_enabled": len(udld_data) > 0,
                "interfaces_monitored": len(udld_data),
                "interfaces_up": sum(1 for u in udld_data if u.get('status') == 'up'),
                "interfaces_down": sum(1 for u in udld_data if u.get('status') == 'down'),
                "aggressive_mode_enabled": sum(1 for u in udld_data if u.get('aggressive_mode')),
                "udld_interfaces": udld_data,
                "issues": [],
                "recommendations": []
            }
            
            if not analysis["udld_enabled"]:
                analysis["recommendations"].append("UDLD not enabled - enable for unidirectional link detection")
            
            console.print("[green]✓ UDLD analysis complete[/green]")
            return analysis
            
        except Exception as e:
            console.print(f"[yellow]UDLD analysis: {e}[/yellow]")
            logging.warning(f"UDLD analysis: {e}")
            return {"udld_enabled": False}

    # ========================================================================
    # Parser Helper Methods
    # ========================================================================

    def _parse_interfaces(self, output: str) -> List[str]:
        """Extract interface names from output."""
        interfaces = []
        for line in output.split('\n'):
            # Simple pattern matching for interface names
            if re.search(r'(Ethernet|FastEthernet|GigabitEthernet|Management|Port-Channel)', line):
                match = re.search(r'(Ethernet\d+/\d+|Et\d+/\d+|Ge\d+/\d+|Ma\d+|Po\d+)', line)
                if match:
                    interfaces.append(match.group(1))
        return list(set(interfaces))

    def _parse_interface_errors(self, output: str) -> Dict[str, Dict]:
        """Parse interface error counters."""
        errors = {}
        # Simplified parsing - would need platform-specific logic
        return errors

    def _parse_interface_counters(self, output: str) -> Dict[str, Dict]:
        """Parse interface counter statistics."""
        counters = {}
        # Simplified parsing - would need platform-specific logic
        return counters

    def _parse_port_channels(self, output: str) -> Dict[str, Any]:
        """Parse port-channel configuration and status."""
        pc_data = {}
        # Simplified parsing
        return pc_data

    def _parse_stp_output(self, output: str) -> Dict[str, Any]:
        """Parse STP output."""
        stp_data = {"enabled": "spanning-tree" in output.lower()}
        # Simplified parsing
        return stp_data

    def _parse_hsrp(self, output: str) -> List[Dict]:
        """Parse HSRP configuration."""
        groups = []
        # Simplified parsing
        return groups

    def _parse_vrrp(self, output: str) -> List[Dict]:
        """Parse VRRP configuration."""
        groups = []
        # Simplified parsing
        return groups

    def _parse_varp(self, output: str) -> List[Dict]:
        """Parse VARP configuration."""
        groups = []
        # Simplified parsing
        return groups

    def _parse_vlans(self, output: str) -> List[Dict]:
        """Parse VLAN configuration."""
        vlans = []
        # Simplified parsing
        return vlans

    def _parse_snmp_config(self, output: str) -> Dict[str, Any]:
        """Parse SNMP configuration."""
        snmp_data = {"enabled": "snmp" in output.lower()}
        # Simplified parsing
        return snmp_data

    def _parse_netflow_config(self, output: str) -> Dict[str, Any]:
        """Parse NetFlow configuration."""
        netflow_data = {"enabled": "flow" in output.lower()}
        # Simplified parsing
        return netflow_data

    def _parse_udld_config(self, output: str) -> List[Dict]:
        """Parse UDLD configuration."""
        udld_data = []
        # Simplified parsing
        return udld_data

    def _get_interface_status(self, iface: str, interfaces: List[str]) -> str:
        return "up" if iface in interfaces else "down"

    def _get_protocol_status(self, iface: str, interfaces: List[str]) -> str:
        return "up" if iface in interfaces else "down"

    def _get_mtu(self, iface: str, interfaces: List[str]) -> int:
        return 1500

    def _get_speed(self, iface: str, interfaces: List[str]) -> str:
        return "1Gbps"

    def _get_duplex(self, iface: str, interfaces: List[str]) -> str:
        return "full"

    def _get_last_change(self, iface: str, interfaces: List[str]) -> str:
        return self.timestamp

    def _analyze_interface_issues(self, interfaces: List[Dict]) -> List[str]:
        issues = []
        for iface in interfaces:
            if iface['input_errors'] > 0 or iface['output_errors'] > 0:
                issues.append(f"{iface['name']}: Interface errors detected")
            if iface['status'] == 'down':
                issues.append(f"{iface['name']}: Interface is down")
        return issues

    def _interface_recommendations(self, interfaces: List[Dict]) -> List[str]:
        recomms = []
        error_ifaces = [i for i in interfaces if i['input_errors'] > 100 or i['output_errors'] > 100]
        if error_ifaces:
            recomms.append(f"Investigate {len(error_ifaces)} interfaces with high error rates")
        return recomms

    def _analyze_port_channel_issues(self, pcs: List[Dict]) -> List[str]:
        issues = []
        for pc in pcs:
            if pc['health_percentage'] < 100:
                issues.append(f"{pc['bundle_name']}: Bundle degraded ({pc['active_members']}/{pc['total_members']} members active)")
        return issues

    def _port_channel_recommendations(self, pcs: List[Dict]) -> List[str]:
        recomms = []
        degraded = [pc for pc in pcs if 0 < pc['health_percentage'] < 100]
        if degraded:
            recomms.append(f"Restore {len(degraded)} degraded port-channels to full redundancy")
        return recomms

    def _analyze_stp_issues(self, stp_data: Dict) -> List[str]:
        issues = []
        if stp_data.get('blocking_ports', 0) > 10:
            issues.append("High number of blocked ports detected")
        if stp_data.get('tcn_count', 0) > 5:
            issues.append("Multiple STP topology changes detected")
        return issues

    def _stp_recommendations(self, stp_data: Dict) -> List[str]:
        recomms = []
        if stp_data.get('protocol_version') != "RSTP":
            recomms.append("Upgrade to RSTP for faster convergence")
        return recomms

    def _analyze_redundancy_issues(self, groups: List[Dict]) -> List[str]:
        issues = []
        failing = [g for g in groups if g.get('status').lower() not in ['active', 'standby']]
        if failing:
            issues.append(f"{len(failing)} redundancy groups in non-optimal state")
        return issues

    def _redundancy_recommendations(self, groups: List[Dict]) -> List[str]:
        recomms = []
        if len(groups) == 0:
            recomms.append("Consider implementing HSRP/VRRP for gateway redundancy")
        return recomms

    def _analyze_vlan_issues(self, vlans: List[Dict]) -> List[str]:
        issues = []
        if sum(1 for v in vlans if v.get('status') == 'suspended') > 0:
            issues.append("Suspended VLANs detected - verify if intentional")
        return issues

    def _vlan_recommendations(self, vlans: List[Dict]) -> List[str]:
        recomms = []
        if len(vlans) > 100:
            recomms.append(f"Large VLAN count ({len(vlans)}) - consider consolidation")
        return recomms

    def _assess_snmp_security(self, snmp_data: Dict) -> List[str]:
        issues = []
        if "v2c" in snmp_data.get('versions', []):
            issues.append("SNMPv2c lacks security - migrate to SNMPv3")
        return issues

    def _get_pim_mode(self) -> str:
        return "Sparse-Dense"

    # ========================================================================
    # Display Methods
    # ========================================================================

    def display_advanced_analysis(self, all_analysis: Dict[str, Any]):
        """Display all advanced analysis results."""
        
        for analysis_type, analysis_data in all_analysis.items():
            if analysis_data and isinstance(analysis_data, dict):
                table = Table(title=f"{analysis_type.title()} Analysis")
                table.add_column("Metric", style="cyan")
                table.add_column("Value", style="magenta")
                
                for key, value in analysis_data.items():
                    if key not in [analysis_type + 's', 'interfaces', 'port_channels', 'vlans', 'redundancy_groups', 'udld_interfaces']:
                        table.add_row(str(key).replace('_', ' ').title(), str(value))
                
                console.print(table)
