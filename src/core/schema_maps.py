SCHEMA_MAPS = {

    "auth": {
        "1": {
            "timestamp": "timestamp",
            "user": "username",
            "ip": "src_ip",
            "host": "host",
            "action": "action"
        },
        "2": {
            "timestamp": "event_time",
            "user": "identity",
            "ip": "client_ip",
            "host": "device",
            "action": "result"
        },
        "3": {
            "timestamp": "time",
            "user": "record.username",
            "ip": "record.src_ip",
            "host": "record.host",
            "action": "record.action"
        }
    },


    "dns": {
        "1": {
            "timestamp": "timestamp",
            "host": "host",
            "action": "query",
            "ip": "answer"
        },
        "2": {
            "timestamp": "event_time",
            "host": "device",
            "action": "query",
            "ip": "answer"
        },
        "3": {
            "timestamp": "time",
            "host": "record.host",
            "action": "record.query",
            "ip": "record.answer"
        }
    },


    "endpoint": {
        "1": {
            "timestamp": "timestamp",
            "user": "user",
            "host": "host",
            "action": "event",
            "ip": "host"
        },
        "2": {
            "timestamp": "event_time",
            "user": "identity",
            "host": "device",
            "action": "event_name",
            "ip": "device"
        },
        "3": {
            "timestamp": "time",
            "user": "record.user",
            "host": "record.host",
            "action": "record.event",
            "ip": "record.host"
        }
    },


    "firewall": {
        "1": {
            "timestamp": "timestamp",
            "ip": "src_ip",
            "host": "src_ip",
            "action": "action"
        },
        "2": {
            "timestamp": "event_time",
            "ip": "client_ip",
            "host": "client_ip",
            "action": "result"
        },
        "3": {
            "timestamp": "time",
            "ip": "record.src_ip",
            "host": "record.src_ip",
            "action": "record.action"
        }
    },


    "web": {
        "1": {
            "timestamp": "timestamp",
            "ip": "src_ip",
            "host": "host",
            "action": "path"
        },
        "2": {
            "timestamp": "event_time",
            "ip": "client_ip",
            "host": "device",
            "action": "path"
        },
        "3": {
            "timestamp": "time",
            "ip": "record.src_ip",
            "host": "record.host",
            "action": "record.path"
        }
    }

}