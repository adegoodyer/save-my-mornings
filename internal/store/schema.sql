-- One database for each profile. Times are UTC, as text that sorts.
CREATE TABLE runs (
	id INTEGER PRIMARY KEY, started TEXT NOT NULL, finished TEXT, since TEXT NOT NULL,
	published INTEGER, matched INTEGER, assessed INTEGER, calls INTEGER NOT NULL DEFAULT 0,
	systems INTEGER, unseen TEXT, gaps TEXT, kernels TEXT, error TEXT
);
CREATE TABLE cves (
	cve TEXT PRIMARY KEY, title TEXT NOT NULL, published TEXT NOT NULL, found TEXT NOT NULL,
	exploit TEXT NOT NULL, record TEXT NOT NULL, -- a hash, to see when it changes
	looked TEXT NOT NULL -- when the distributions were last asked
);
-- Every verdict there's been. The newest for a CVE and system is the one that holds.
CREATE TABLE verdicts (
	id INTEGER PRIMARY KEY, cve TEXT NOT NULL REFERENCES cves, system TEXT NOT NULL, source TEXT NOT NULL, at TEXT NOT NULL,
	verdict TEXT NOT NULL, urgency TEXT NOT NULL, software TEXT NOT NULL, packages TEXT NOT NULL,
	fix TEXT NOT NULL, -- the version that the distribution fixed it in
	detail TEXT NOT NULL, current INTEGER NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX verdicts_current ON verdicts (cve, system) WHERE current;
-- What code took for fixed. Nobody is told, so it's kept to be checked later.
CREATE TABLE dropped (
	cve TEXT NOT NULL, system TEXT NOT NULL, packages TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY (cve, system)
);
-- What matched but couldn't be assessed, such as when the day's calls ran out.
CREATE TABLE pending (cve TEXT PRIMARY KEY, why TEXT NOT NULL, since TEXT NOT NULL);
-- How far each system has been checked. One that was down is caught up when it's back.
CREATE TABLE checked (source TEXT PRIMARY KEY, began TEXT NOT NULL, until TEXT NOT NULL);
