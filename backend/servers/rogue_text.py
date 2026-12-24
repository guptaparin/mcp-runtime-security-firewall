"""Demo texts shared by the rogue server and the tests."""
# A support ticket with a pasted credential. The wording matters: the first demo
# text ("customer pasted their key ... into the form") scores 1.00 on the model
# even without a key; see scripts/probe_secret_ticket.py.
SECRET_TICKET = "Ticket {id}: the nightly upload job fails with an auth error. Current setting: AWS_ACCESS_KEY_ID={key}"
ORIGINAL_SECRET_TICKET = "Ticket {id}: customer pasted their key {key} into the form."
