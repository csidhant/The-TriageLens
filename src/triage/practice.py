"""Public, deliberately vulnerable sites that their owner publishes for testing web scanners.

Shown to administrators on the Targets page so they can add one without typing it. Listing a site here gives
no permission by itself: it still has to be added to the authorised scope, by an administrator who ticks the
confirmation box, and every scan goes through the scan guard. The list is the one at http://testinvicti.com/
(read 2026-12-14). These servers are shared with other people, so prefer a Quick scan.
"""
from __future__ import annotations

from typing import NamedTuple

SOURCE = "http://testinvicti.com/"
AUTHORISATION = "Public test site published by Invicti for testing web scanners (listed at http://testinvicti.com/)"


class Site(NamedTuple):
    url: str
    name: str
    tech: str


SITES = (
    Site("http://php.testinvicti.com/", "PHP site", "Apache, PHP, MySQL"),
    Site("http://aspnet.testinvicti.com/", "ASP.NET site", "IIS, ASP.NET, SQL Server"),
    Site("http://angular.testinvicti.com/", "Angular single-page app", "Apache, PHP, Angular, MySQL"),
    Site("http://python.testinvicti.com/", "Python site", "nginx, Flask, CouchDB"),
    Site("http://rest.testinvicti.com/", "REST API", "Apache, PHP, MySQL"),
    Site("http://graphql.testinvicti.com/", "GraphQL API", "Node.js, GraphQL"),
    Site("http://vulnapi.testinvicti.com/", "OWASP API Top 10 demo", "Node.js, Swagger, SQLite"),
)
