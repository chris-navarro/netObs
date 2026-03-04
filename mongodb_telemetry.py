"""
MongoDB Telemetry Integration for Network Observability
Pushes analyzed network data to MongoDB as "Net_OBs Telemetry"
Data storage and retrieval
"""

import logging
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
from pymongo import MongoClient, ASCENDING, DESCENDING
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError
from rich.console import Console
import json

console = Console()

class MongoDBTelemetryClient:
    """
    MongoDB client for Network Observability Telemetry
    Handles connection, storage, and retrieval of network analysis data
    """

    def __init__(self, 
                 host: str = "192.168.0.50",
                 port: int = 27017,
                 database: str = "Net_Observability",
                 collection: str = "Telemetry",
                 username: Optional[str] = None,
                 password: Optional[str] = None,
                 timeout: int = 5000):
        """
        Initialize MongoDB Telemetry Client
        
        Args:
            host: MongoDB host IP/hostname
            port: MongoDB port (default: 27017)
            database: Database name (default: Net_Observability)
            collection: Collection name (default: Telemetry)
            username: Optional MongoDB username
            password: Optional MongoDB password
            timeout: Connection timeout in milliseconds
        """
        self.host = host
        self.port = port
        self.database_name = database
        self.collection_name = collection
        self.timeout = timeout
        
        # Build connection string with authentication if provided
        if username and password:
            connection_string = f"mongodb://{username}:{password}@{host}:{port}/{database}?authSource=admin"
        else:
            connection_string = f"mongodb://{host}:{port}/"
        
        try:
            self.client = MongoClient(
                connection_string,
                serverSelectionTimeoutMS=timeout,
                connectTimeoutMS=timeout,
                authSource='admin' if username and password else None
            )
            # Test connection
            self.client.admin.command('ping')
            console.print(f"[green]✓ MongoDB connection successful: {host}:{port}[/green]")
            logging.info(f"Connected to MongoDB at {host}:{port}")
            
            # Get database and collection references
            self.db = self.client[database]
            self.collection = self.db[collection]
            
            # Create indexes for efficient querying
            self._create_indexes()
            
        except Exception as e:
            console.print(f"[red]✗ MongoDB connection failed: {e}[/red]")
            logging.error(f"MongoDB connection error: {e}")
            self.client = None
            self.db = None
            self.collection = None

    def _create_indexes(self):
        """Create indexes for common queries"""
        try:
            # Index on hostname + timestamp for device history
            self.collection.create_index([("hostname", ASCENDING), ("timestamp", DESCENDING)])
            
            # Index on analysis_type for filtering by protocol
            self.collection.create_index([("analysis_type", ASCENDING)])
            
            # Index on timestamp for time-range queries
            self.collection.create_index([("timestamp", DESCENDING)])
            
            # Compound index for site + role filtering
            self.collection.create_index([("site", ASCENDING), ("role", ASCENDING)])
            
            logging.info("MongoDB indexes created successfully")
        except Exception as e:
            logging.warning(f"Failed to create indexes: {e}")

    def push_interface_analysis(self, 
                               hostname: str,
                               interface_data: Dict[str, Any],
                               device_id: Optional[str] = None,
                               site: Optional[str] = None,
                               role: Optional[str] = None) -> bool:
        """
        Push interface analysis to MongoDB
        
        Args:
            hostname: Device hostname
            interface_data: Interface analysis dict (from advanced_analyzer)
            device_id: Device ID from Nautobot
            site: Site/DC name
            role: Device role
        
        Returns:
            True if successful, False otherwise
        """
        if self.collection is None:
            console.print("[yellow]⚠ MongoDB not connected[/yellow]")
            return False
        
        try:
            document = {
                "timestamp": datetime.utcnow(),
                "hostname": hostname,
                "device_id": device_id,
                "site": site,
                "role": role,
                "analysis_type": "interfaces",
                "data": interface_data,
                "_ttl_days": 90  # Data retention
            }
            
            result = self.collection.insert_one(document)
            console.print(f"[green]✓ Interface analysis pushed for {hostname}[/green]")
            logging.info(f"Inserted interface analysis document: {result.inserted_id}")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Failed to push interface analysis: {e}[/red]")
            logging.error(f"MongoDB insertion error: {e}")
            return False

    def push_redundancy_analysis(self,
                                hostname: str,
                                redundancy_data: Dict[str, Any],
                                protocol_type: str,  # HSRP, VRRP, VARP, LAG, STP
                                device_id: Optional[str] = None,
                                site: Optional[str] = None,
                                role: Optional[str] = None) -> bool:
        """
        Push redundancy protocol analysis (HSRP/VRRP/VARP/LAG/STP)
        
        Args:
            hostname: Device hostname
            redundancy_data: Redundancy analysis dict
            protocol_type: Protocol type for categorization
            device_id: Device ID from Nautobot
            site: Site/DC name
            role: Device role
        
        Returns:
            True if successful, False otherwise
        """
        if self.collection is None:
            console.print("[yellow]⚠ MongoDB not connected[/yellow]")
            return False
        
        try:
            document = {
                "timestamp": datetime.utcnow(),
                "hostname": hostname,
                "device_id": device_id,
                "site": site,
                "role": role,
                "analysis_type": f"redundancy_{protocol_type.lower()}",
                "protocol": protocol_type,
                "data": redundancy_data,
                "_ttl_days": 90
            }
            
            result = self.collection.insert_one(document)
            console.print(f"[green]✓ {protocol_type} analysis pushed for {hostname}[/green]")
            logging.info(f"Inserted {protocol_type} analysis document: {result.inserted_id}")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Failed to push {protocol_type} analysis: {e}[/red]")
            logging.error(f"MongoDB insertion error: {e}")
            return False

    def push_multicast_analysis(self,
                               hostname: str,
                               multicast_data: Dict[str, Any],
                               device_id: Optional[str] = None,
                               site: Optional[str] = None,
                               role: Optional[str] = None) -> bool:
        """
        Push multicast (PIM/IGMP) analysis to MongoDB
        """
        if self.collection is None:
            console.print("[yellow]⚠ MongoDB not connected[/yellow]")
            return False
        
        try:
            document = {
                "timestamp": datetime.utcnow(),
                "hostname": hostname,
                "device_id": device_id,
                "site": site,
                "role": role,
                "analysis_type": "multicast",
                "data": multicast_data,
                "_ttl_days": 90
            }
            
            result = self.collection.insert_one(document)
            console.print(f"[green]✓ Multicast analysis pushed for {hostname}[/green]")
            logging.info(f"Inserted multicast analysis document: {result.inserted_id}")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Failed to push multicast analysis: {e}[/red]")
            logging.error(f"MongoDB insertion error: {e}")
            return False

    def push_snmp_analysis(self,
                          hostname: str,
                          snmp_data: Dict[str, Any],
                          device_id: Optional[str] = None,
                          site: Optional[str] = None,
                          role: Optional[str] = None) -> bool:
        """
        Push SNMP configuration audit to MongoDB
        """
        if self.collection is None:
            console.print("[yellow]⚠ MongoDB not connected[/yellow]")
            return False
        
        try:
            document = {
                "timestamp": datetime.utcnow(),
                "hostname": hostname,
                "device_id": device_id,
                "site": site,
                "role": role,
                "analysis_type": "snmp_audit",
                "data": snmp_data,
                "_ttl_days": 90
            }
            
            result = self.collection.insert_one(document)
            console.print(f"[green]✓ SNMP audit pushed for {hostname}[/green]")
            logging.info(f"Inserted SNMP analysis document: {result.inserted_id}")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Failed to push SNMP analysis: {e}[/red]")
            logging.error(f"MongoDB insertion error: {e}")
            return False

    def push_netflow_analysis(self,
                             hostname: str,
                             netflow_data: Dict[str, Any],
                             device_id: Optional[str] = None,
                             site: Optional[str] = None,
                             role: Optional[str] = None) -> bool:
        """
        Push NetFlow/sFlow telemetry analysis to MongoDB
        """
        if self.collection is None:
            console.print("[yellow]⚠ MongoDB not connected[/yellow]")
            return False
        
        try:
            document = {
                "timestamp": datetime.utcnow(),
                "hostname": hostname,
                "device_id": device_id,
                "site": site,
                "role": role,
                "analysis_type": "netflow",
                "data": netflow_data,
                "_ttl_days": 90
            }
            
            result = self.collection.insert_one(document)
            console.print(f"[green]✓ NetFlow analysis pushed for {hostname}[/green]")
            logging.info(f"Inserted NetFlow analysis document: {result.inserted_id}")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Failed to push NetFlow analysis: {e}[/red]")
            logging.error(f"MongoDB insertion error: {e}")
            return False

    def push_udld_analysis(self,
                          hostname: str,
                          udld_data: Dict[str, Any],
                          device_id: Optional[str] = None,
                          site: Optional[str] = None,
                          role: Optional[str] = None) -> bool:
        """
        Push UDLD link protection analysis to MongoDB
        """
        if self.collection is None:
            console.print("[yellow]⚠ MongoDB not connected[/yellow]")
            return False
        
        try:
            document = {
                "timestamp": datetime.utcnow(),
                "hostname": hostname,
                "device_id": device_id,
                "site": site,
                "role": role,
                "analysis_type": "udld",
                "data": udld_data,
                "_ttl_days": 90
            }
            
            result = self.collection.insert_one(document)
            console.print(f"[green]✓ UDLD analysis pushed for {hostname}[/green]")
            logging.info(f"Inserted UDLD analysis document: {result.inserted_id}")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Failed to push UDLD analysis: {e}[/red]")
            logging.error(f"MongoDB insertion error: {e}")
            return False

    def push_vlan_analysis(self,
                          hostname: str,
                          vlan_data: Dict[str, Any],
                          device_id: Optional[str] = None,
                          site: Optional[str] = None,
                          role: Optional[str] = None) -> bool:
        """
        Push VLAN configuration and status analysis to MongoDB
        """
        if self.collection is None:
            console.print("[yellow]⚠ MongoDB not connected[/yellow]")
            return False
        
        try:
            document = {
                "timestamp": datetime.utcnow(),
                "hostname": hostname,
                "device_id": device_id,
                "site": site,
                "role": role,
                "analysis_type": "vlans",
                "data": vlan_data,
                "_ttl_days": 90
            }
            
            result = self.collection.insert_one(document)
            console.print(f"[green]✓ VLAN analysis pushed for {hostname}[/green]")
            logging.info(f"Inserted VLAN analysis document: {result.inserted_id}")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Failed to push VLAN analysis: {e}[/red]")
            logging.error(f"MongoDB insertion error: {e}")
            return False

    def get_device_history(self, 
                          hostname: str,
                          analysis_type: Optional[str] = None,
                          days: int = 7) -> List[Dict[str, Any]]:
        """
        Retrieve historical analysis for a device
        
        Args:
            hostname: Device hostname
            analysis_type: Optional filter by analysis type
            days: Number of days to retrieve (default: 7)
        
        Returns:
            List of analysis documents
        """
        if self.collection is None:
            return []
        
        try:
            cutoff_date = datetime.utcnow() - timedelta(days=days)
            query = {
                "hostname": hostname,
                "timestamp": {"$gte": cutoff_date}
            }
            
            if analysis_type:
                query["analysis_type"] = analysis_type
            
            results = list(self.collection.find(query).sort("timestamp", DESCENDING))
            logging.info(f"Retrieved {len(results)} documents for {hostname}")
            return results
            
        except Exception as e:
            logging.error(f"Error retrieving device history: {e}")
            return []

    def get_site_health(self, 
                       site: str,
                       days: int = 1) -> Dict[str, Any]:
        """
        Get health summary for all devices in a site
        """
        if self.collection is None:
            return {}
        
        try:
            cutoff_date = datetime.utcnow() - timedelta(days=days)
            pipeline = [
                {
                    "$match": {
                        "site": site,
                        "timestamp": {"$gte": cutoff_date}
                    }
                },
                {
                    "$group": {
                        "_id": "$hostname",
                        "analysis_types": {"$push": "$analysis_type"},
                        "latest_timestamp": {"$max": "$timestamp"}
                    }
                },
                {
                    "$sort": {"latest_timestamp": -1}
                }
            ]
            
            results = list(self.collection.aggregate(pipeline))
            logging.info(f"Retrieved site health for {site}: {len(results)} devices")
            return {"site": site, "devices": results}
            
        except Exception as e:
            logging.error(f"Error retrieving site health: {e}")
            return {}

    def push_routing_analysis(self,
                             hostname: str,
                             routing_data: Dict[str, Any],
                             device_id: Optional[str] = None,
                             site: Optional[str] = None,
                             role: Optional[str] = None) -> bool:
        """
        Push routing table analysis (BGP, OSPF, EIGRP, RIP, Static routes) to MongoDB
        
        Args:
            hostname: Device hostname
            routing_data: Routing analysis dict (from device_analyzer)
            device_id: Device ID from Nautobot
            site: Site/DC name
            role: Device role
        
        Returns:
            True if successful, False otherwise
        """
        if self.collection is None:
            console.print("[yellow]⚠ MongoDB not connected[/yellow]")
            return False
        
        try:
            document = {
                "timestamp": datetime.utcnow(),
                "hostname": hostname,
                "device_id": device_id,
                "site": site,
                "role": role,
                "analysis_type": "routing",
                "data": routing_data,
                "_ttl_days": 90  # Data retention
            }
            
            result = self.collection.insert_one(document)
            console.print(f"[green]✓ Routing analysis pushed for {hostname}[/green]")
            logging.info(f"Inserted routing analysis document: {result.inserted_id}")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Failed to push routing analysis: {e}[/red]")
            logging.error(f"MongoDB insertion error: {e}")
            return False

    def push_advanced_interface_analysis(self,
                                       hostname: str,
                                       interface_analysis: Dict[str, Any],
                                       device_id: Optional[str] = None,
                                       site: Optional[str] = None,
                                       role: Optional[str] = None) -> bool:
        """
        Push advanced interface analysis with speed, duplex, errors, etc. to MongoDB
        
        Args:
            hostname: Device hostname
            interface_analysis: Interface analysis dict (from advanced_analyzer)
            device_id: Device ID from Nautobot
            site: Site/DC name
            role: Device role
        
        Returns:
            True if successful, False otherwise
        """
        if self.collection is None:
            console.print("[yellow]⚠ MongoDB not connected[/yellow]")
            return False
        
        try:
            document = {
                "timestamp": datetime.utcnow(),
                "hostname": hostname,
                "device_id": device_id,
                "site": site,
                "role": role,
                "analysis_type": "interfaces_advanced",
                "data": interface_analysis,
                "_ttl_days": 90  # Data retention
            }
            
            result = self.collection.insert_one(document)
            console.print(f"[green]✓ Advanced interface analysis pushed for {hostname}[/green]")
            logging.info(f"Inserted advanced interface analysis document: {result.inserted_id}")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Failed to push advanced interface analysis: {e}[/red]")
            logging.error(f"MongoDB insertion error: {e}")
            return False

    def push_bgp_analysis(self,
                        hostname: str,
                        bgp_data: Dict[str, Any],
                        device_id: Optional[str] = None,
                        site: Optional[str] = None,
                        role: Optional[str] = None) -> bool:
        """
        Push BGP configuration and status analysis to MongoDB
        
        Args:
            hostname: Device hostname
            bgp_data: BGP analysis dict (from device_analyzer)
            device_id: Device ID from Nautobot
            site: Site/DC name
            role: Device role
        
        Returns:
            True if successful, False otherwise
        """
        if self.collection is None:
            console.print("[yellow]⚠ MongoDB not connected[/yellow]")
            return False
        
        try:
            document = {
                "timestamp": datetime.utcnow(),
                "hostname": hostname,
                "device_id": device_id,
                "site": site,
                "role": role,
                "analysis_type": "bgp",
                "protocol": "BGP",
                "data": bgp_data,
                "_ttl_days": 90
            }
            
            result = self.collection.insert_one(document)
            console.print(f"[green]✓ BGP analysis pushed for {hostname}[/green]")
            logging.info(f"Inserted BGP analysis document: {result.inserted_id}")
            return True
            
        except Exception as e:
            console.print(f"[red]✗ Failed to push BGP analysis: {e}[/red]")
            logging.error(f"MongoDB insertion error: {e}")
            return False

    def close(self):
        """Close MongoDB connection"""
        if self.client:
            self.client.close()
            console.print("[yellow]MongoDB connection closed[/yellow]")
            logging.info("MongoDB connection closed")


# Convenience function for quick telemetry push
def push_telemetry(hostname: str,
                   analysis_type: str,
                   data: Dict[str, Any],
                   mongo_host: str = "192.168.0.50",
                   mongo_port: int = 27017,
                   device_id: Optional[str] = None,
                   site: Optional[str] = None,
                   role: Optional[str] = None) -> bool:
    """
    Quick function to push telemetry to MongoDB
    
    Args:
        hostname: Device hostname
        analysis_type: Type of analysis (interfaces, redundancy_hsrp, etc.)
        data: Analysis data dict
        mongo_host: MongoDB host (default: 192.168.0.50)
        mongo_port: MongoDB port (default: 27017)
        device_id: Optional device ID from Nautobot
        site: Optional site name
        role: Optional device role
    
    Returns:
        True if successful, False otherwise
    """
    client = MongoDBTelemetryClient(host=mongo_host, port=mongo_port)
    
    if client.collection is None:
        return False
    
    try:
        document = {
            "timestamp": datetime.utcnow(),
            "hostname": hostname,
            "device_id": device_id,
            "site": site,
            "role": role,
            "analysis_type": analysis_type,
            "data": data,
            "_ttl_days": 90
        }
        
        result = client.collection.insert_one(document)
        console.print(f"[green]✓ {analysis_type} pushed for {hostname}[/green]")
        return True
        
    except Exception as e:
        console.print(f"[red]✗ Failed to push telemetry: {e}[/red]")
        logging.error(f"Telemetry push error: {e}")
        return False
    finally:
        client.close()
