# azimuth-identity-operator

The identity operator manages access to services exposed by Azimuth platforms.
Platform users can sign in to those services without signing in to the Azimuth portal.
The [identity guide](https://github.com/azimuth-cloud/azimuth-config/blob/devel/docs/architecture/identity.md) describes how platform users and platform admins sign in.

A `Realm` represents a Keycloak realm.
An `OIDCClient` registers a client in that realm.
For each `Platform`, the operator creates a Keycloak group for the whole platform and a subgroup for each Zenith service it exposes.
A platform admin can grant access to an individual service by adding a user to its group.

To check a platform's access configuration, select the tenancy namespace on the management cluster and list its resources.

```sh
kubectl get realms.identity.azimuth.stackhpc.com
kubectl get platforms.identity.azimuth.stackhpc.com
```

When the `Platform` phase is `Ready`, its `status.rootGroup` and `status.zenithServiceSubgroups` show the group paths to look up in Keycloak.
