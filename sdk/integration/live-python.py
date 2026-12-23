"""Exercise the real running gateway passed in by the integration runner."""
import os
from datetime import datetime, timezone, timedelta
from oaap_sdk import AdminClient, AgentClient, GrantRequest, Invocation, verify_action, verify_receipt, verify_chain, verify_checkpoint, Checkpoint, OAAPError
base=os.environ["OAAP_TEST_ORIGIN"]
admin=AdminClient(base,os.environ["OAAP_TEST_ADMIN"])
principal="python-person"
assert admin.manifest().version=="oaap/0.1"
# This test controls the local gateway and acquires its key directly. Real clients provision trusted keys independently.
key=admin.discover_keys()[0]
grant=admin.grant(GrantRequest(principal=principal,agent="python-agent",tools=["crm.read","crm.delete"],data_scopes=["demo"],expires_at=(datetime.now(timezone.utc)+timedelta(minutes=2)).isoformat(timespec="milliseconds").replace("+00:00","Z"),budget_minor=7,currency="USD"))
a=AgentClient(base,grant.token)
req=Invocation(tool="crm.read",data_scope="demo",arguments={"record_id":"record-1"},idempotency_key="k-python-1",correlation_id="corr-python")
result=a.invoke(req)
assert result.decision=="ALLOW"
assert verify_action(result.receipt,key,req).receipt_id==result.receipt.receipt_id
assert result.outcome_receipt is not None
verify_receipt(result.outcome_receipt,key)
assert a.invoke(req).receipt.receipt_id==result.receipt.receipt_id
delete=Invocation(tool="crm.delete",data_scope="demo",arguments={"record_id":"record-1"},idempotency_key="k-python-2",correlation_id="corr-python")
hold=a.invoke(delete)
assert hold.decision=="HOLD"
verify_action(hold.receipt,key,delete)
denied=admin.approve(hold.invocation_id,"deny","integration test denial")
assert denied.decision=="DENY"
verify_action(denied.receipt,key,delete)
head=verify_checkpoint(admin.checkpoint(principal),key)
receipts=admin.receipts(principal)
assert verify_chain(receipts,{key.kid:key},Checkpoint(principal=principal,sequence=0,receipt_id=None),head)==head
admin.revoke(grant.grant_id)
post_revoke=a.invoke(Invocation(tool="crm.read",data_scope="demo",arguments={"record_id":"record-1"},idempotency_key="k-python-3",correlation_id="corr-python"))
assert post_revoke.decision=="DENY"
print("Python real gateway: read, idempotency, hold, deny, signed checkpoint, revocation verified")
