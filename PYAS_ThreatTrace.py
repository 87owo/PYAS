import ipaddress
import threading
from collections import OrderedDict, defaultdict, deque


class ThreatHistory:
    def __init__(self):
        self.lock = threading.Lock()
        self.processes = OrderedDict()
        self.connections = OrderedDict()
        self.registry = OrderedDict()

    @staticmethod
    def identity(pid, created):
        return f"{pid}:{created}" if type(pid) is int and pid > 0 and isinstance(created, str) and (
            created.isascii() and created.isdecimal() and len(created) <= 20
        ) else None

    def process(self, pid, created, name, parent=None):
        key = self.identity(pid, created)
        if not key:
            return
        with self.lock:
            if parent:
                parent_pid, parent_created, parent_name = parent
                parent_key = self.identity(parent_pid, parent_created)
                if not parent_key or int(parent_created) >= int(created):
                    parent_key = None
                elif parent_key not in self.processes:
                    self.processes[parent_key] = {
                        "id": parent_key, "pid": parent_pid, "name": parent_name, "parent": None,
                    }
            else:
                parent_key = None
            self.processes[key] = {"id": key, "pid": pid, "name": name, "parent": parent_key}
            self.processes.move_to_end(key)
            while len(self.processes) > 2048:
                self.processes.popitem(last=False)

    def network(self, pid, created, address, port, timestamp):
        key = self.identity(pid, created)
        if not key or not ipaddress.ip_address(address).is_global:
            return
        with self.lock:
            events = self.connections.setdefault(key, deque(maxlen=6))
            events.append({"owner": key, "target": f"{address}:{port}", "timestamp": timestamp})
            self.connections.move_to_end(key)
            while len(self.connections) > 512:
                self.connections.popitem(last=False)

    def registry_block(self, pid, created, target, detail, timestamp, event_id=None):
        key = self.identity(pid, created)
        if not key or not target:
            return
        with self.lock:
            events = self.registry.setdefault(key, deque(maxlen=5))
            event = {"owner": key, "target": target[:260], "detail": detail[:120], "timestamp": timestamp}
            if event_id is not None:
                event["event_id"] = event_id
            events.append(event)
            self.registry.move_to_end(key)
            while len(self.registry) > 256:
                self.registry.popitem(last=False)

    def incident(self, pid, created, image=None):
        key = self.identity(pid, created)
        if not key:
            return None
        with self.lock:
            actor = self.processes.get(key, {"id": key, "pid": pid, "name": image, "parent": None})
            selected = {key: actor}
            current = actor
            for _ in range(4):
                current = self.processes.get(current["parent"])
                if not current or current["id"] in selected:
                    break
                selected[current["id"]] = current
            children = defaultdict(list)
            for process in self.processes.values():
                children[process["parent"]].append(process)
            pending = deque([key])
            truncated = False
            while pending and not truncated:
                for process in children[pending.popleft()]:
                    child = process["id"]
                    if child in selected:
                        continue
                    if len(selected) >= 20:
                        truncated = True
                        break
                    selected[child] = process
                    pending.append(child)
            connections = [event for owner in selected for event in self.connections.get(owner, ())]
            registry = [event for owner in selected for event in self.registry.get(owner, ())]
            return {
                "actor": key,
                "actor_image": image,
                "processes": list(selected.values()),
                "network": sorted(connections, key=lambda event: event["timestamp"])[-12:],
                "registry": sorted(registry, key=lambda event: event["timestamp"])[-6:],
                "truncated": truncated or len(connections) > 12 or len(registry) > 6,
            }
