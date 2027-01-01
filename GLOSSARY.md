# Scytale

Self-hosted secrets management platform for organizing, securing, and delivering application secrets across teams and workloads.

## Language

### Hierarchy & Vault

**Instance**:
A single self-hosted Scytale deployment owning global configuration, Users, the Root Key, and Organizations.
_Avoid_: Server, Cluster, Deployment

**Organization**:
A top-level tenant isolation boundary within an Instance that owns Projects, Machine Identities, Organization Roles, and Organization Memberships.
_Avoid_: Org, Tenant, Workspace, Account

**Project**:
A secrets vault container within an Organization that owns a Project DEK, Environments, Tags, Project Roles, and Project Memberships.
_Avoid_: Workspace, Vault, App

**Environment**:
An ordered deployment stage within a Project (such as `dev`, `staging`, or `prod`) that owns a single Folder tree.
_Avoid_: Stage, Env

**Folder**:
A named node in an Environment's path hierarchy, rooted at the immutable `/` Folder, that contains Secrets, child Folders, and Secret Imports.
_Avoid_: Directory, Secret Folder, Namespace

**Secret**:
A shared key-value entry stored in a Folder and uniquely identified within that Folder by its key.
_Avoid_: Shared Secret, Env Var, Entry

**Secret Version**:
An immutable historical revision of a Secret captured when its payload or metadata changes.
_Avoid_: Revision, Secret Snapshot

**Secret Import**:
An ordered link attached to a Folder that pulls Secrets from another Folder within the same Organization.
_Avoid_: Import Link, Folder Link

**Secret Reference**:
An interpolation expression inside a Secret's value that resolves to another Secret's value when read.
_Avoid_: Secret Variable, Interpolation Link

**Resolved Secret**:
A Secret as delivered to a Principal at a Folder after Secret Imports, Secret References, and any requested Personal Overrides have been applied.
_Avoid_: Expanded Secret, Effective Secret, Computed Secret

**Personal Override**:
A User-owned value override bound to an existing Secret and visible only to that User.
_Avoid_: Personal Secret, User Secret

**Tag**:
A Project-scoped slug (with optional color) attached to Secrets for filtering and conditional authorization.
_Avoid_: Secret Tag, Label

### Identity & Access

**Principal**:
Any authenticated caller — either a User or a Machine Identity — evaluated uniformly by authorization.
_Avoid_: Actor, Subject, Caller

**User**:
A human account scoped to the Instance and uniquely identified by email, able to hold Organization Memberships in one or more Organizations.
_Avoid_: Account, Member

**Instance Admin**:
An Instance-level administrative privilege held by a User to manage Instance settings and Organizations.
_Avoid_: Super Admin, Root User, Server Admin

**User Session**:
A server-tracked authenticated session for a User (Web or CLI) backed by a revocable opaque credential.
_Avoid_: Login Token, Auth Cookie, Refresh Token

**Organization Invitation**:
A time-limited, single-use invitation granting an email address membership in an Organization upon explicit acceptance.
_Avoid_: Org Invite, Pending Member, Placeholder User

**Machine Identity**:
A non-human workload credential holder owned by an Organization that authenticates programmatically and holds Organization and Project Memberships.
_Avoid_: Service Account, Service Token, Bot

**Universal Auth**:
The credential-based authentication method for Machine Identities that exchanges a Client ID and Client Secret for an Access Token.
_Avoid_: Client Credentials Auth, API Key Auth

**Client Secret**:
A revocable Universal Auth credential belonging to a Machine Identity used to mint Access Tokens.
_Avoid_: API Key, Machine Secret, Identity Secret

**Access Token**:
A short-lived, revocable bearer credential issued to a Machine Identity to authenticate API requests within its Organization.
_Avoid_: Identity JWT, Machine Token, Service Token

**Organization Membership**:
The explicit association binding a Principal to an Organization with its assigned Organization Role(s).
_Avoid_: Org Member

**Project Membership**:
The explicit association binding an Organization-member Principal to a Project with its assigned Project Role(s).
_Avoid_: Project Member

**Role**:
A named, reusable set of Permission Rules scoped to either an Organization or a Project.
_Avoid_: Access Group, Profile

**Permission**:
An atomic `(resource, action)` capability governing a single operation on a domain resource.
_Avoid_: Subject, Privilege, Scope

**Permission Rule**:
An authorization statement inside a Role combining an effect, one or more Permissions, and optional scope conditions.
_Avoid_: Policy, Access Rule

### Audit

**Audit Event**:
An immutable record of one action or refused attempt, belonging to exactly one Instance, Organization, or Project.
_Avoid_: Audit Entry, Log Line, Activity

**Audit Log**:
The append-only collection of Audit Events visible at an Instance, Organization, or Project.
_Avoid_: Activity Log, Event Log, Audit Trail

**Audit Actor**:
The originator recorded on an Audit Event: a User, a Machine Identity, a Server Operator, the System, or an Unauthenticated caller.
_Avoid_: Principal (only the User and Machine Identity kinds are Principals)

**Server Operator**:
A person who runs Scytale's server commands on the host, acting outside any User Session.
_Avoid_: Instance Admin, Sysadmin, Root User

### Encryption & Keys

**Root Key**:
The instance-level key encryption key supplied outside the database that wraps and unwraps Data Encryption Keys.
_Avoid_: Master Key, Instance Secret, Encryption Key

**Project DEK**:
A project-scoped Data Encryption Key stored wrapped by the Root Key, isolating the confidentiality of all secret payloads within a single project.
_Avoid_: Project Key, Workspace Key, Vault Key

**System DEK**:
An instance-level Data Encryption Key stored wrapped by the Root Key for non-project platform credentials (such as SMTP or MFA secrets).
_Avoid_: Global DEK, Platform Key
