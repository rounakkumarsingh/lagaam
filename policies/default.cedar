// Lagaam default policy pack. Cedar only says allow or deny; Lagaam reads which policies
// decided: a deny from forbids that are all marked @ask becomes "ask" (hold for a human), a
// deny from any other forbid is final, and a deny because nothing matched is "ask" as well.
//
// Groups: Read, Write, Destroy and Privilege, assigned per operation in internal/policy.
// An operation that is in no group matches no permit here and therefore asks.

// Reading is always fine.
permit (principal, action in Action::"Read", resource);

// Ordinary writes are fine outside protected resources. A resource whose name could not be
// determined counts as protected, so those writes ask.
permit (principal, action in Action::"Write", resource)
when { !resource.protected };

// Deleting anything needs a human.
@ask
@reason("deleting needs your approval")
forbid (principal, action in Action::"Destroy", resource);

// Deleting protected resources is never allowed from an agent.
@reason("the resource is protected, so agents may not delete it")
forbid (principal, action in Action::"Destroy", resource)
when { resource.protected };

// Identity and permission changes need a human; minting keys never happens.
@ask
@reason("changing identities or permissions needs your approval")
forbid (principal, action in Action::"Privilege", resource);

@reason("agents may not create access keys")
forbid (principal, action == Action::"iam:CreateAccessKey", resource);

// An agent must never approve its own requests through the approvals API.
@reason("agents may not call the approvals API")
forbid (principal, action, resource)
when { resource.service == "execute-api" };

// Nor may it tamper with the approval stack itself: writing the approvals table or replacing
// its functions would approve its own requests by another door. Reads stay allowed.
@reason("agents may not change Lagaam's own approval stack")
forbid (principal, action, resource)
when { resource.name like "*lagaam-approvals*" }
unless { action in Action::"Read" };
