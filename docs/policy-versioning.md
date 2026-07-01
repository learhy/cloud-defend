# Policy Versioning

The policy schema version is represented by `MAJOR`.`MINOR`.`PATCH`. 

#### Major

The `MAJOR` number is for breaking changes. If the major version baked in the binary differs with the major version set in the policy, cloud-defend will go in a failed state.
If cloud-defend was previously running with a functioning policy, it will continue to work with that policy.

For example adding a new enum value is a breaking change.

#### Minor

The `MINOR` number is for additions that don't break the policy parsing but might break features. cloud-defend will still work with the provided policy.

For example adding a new selector doesn't break the policy parsing code but the backing
feature will not work.

#### Patch

The `PATCH` number is for backwards compatible bug fixes.
