from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import tomllib


@dataclass
class Profile:
    name: str; token_env: str = ""; cookie_env: str = ""; headers: dict = field(default_factory=dict)
    @property
    def token(self): return os.environ.get(self.token_env,"") if self.token_env else ""
    @property
    def cookie(self): return os.environ.get(self.cookie_env,"") if self.cookie_env else ""
    def auth_headers(self):
        h=dict(self.headers)
        if self.token: h["Authorization"]=f"Bearer {self.token}"
        if self.cookie: h["Cookie"]=self.cookie
        return h
    def secrets(self): return [x for x in (self.token,self.cookie) if x]
@dataclass
class Settings:
    timeout: float = 10.0; max_requests: int = 300; max_response_bytes: int = 2_000_000
    concurrency: int = 1; safety_profile: str = "safe-active"  # passive|safe-active|extended|lab
    allowed_hosts: list = field(default_factory=lambda:["127.0.0.1","localhost","::1"])
    allowed_ports: list = field(default_factory=list); allowed_paths: list = field(default_factory=list)
    authorized: bool = False; proxy: str = ""; ca_bundle: str = ""; verify_tls: bool = True
    max_depth_probe: int = 20; max_batch_probe: int = 20; max_alias_probe: int = 50
    profiles: dict = field(default_factory=dict)
    @classmethod
    def load(cls, path=None):
        s=cls()
        if path:
            data=tomllib.loads(Path(path).read_text())
            for k,v in data.get("gqlprobe",data).items():
                if k=="profiles":
                    for name,p in v.items(): s.profiles[name]=Profile(name,**p)
                elif hasattr(s,k): setattr(s,k,v)
        if "anonymous" not in s.profiles: s.profiles["anonymous"]=Profile("anonymous")
        return s
    def profile(self,name): return self.profiles.get(name, Profile(name))
