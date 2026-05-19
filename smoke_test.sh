#!/bin/bash
export FLASK_APP=app.py
pgrep -f "flask run" || flask run --host=127.0.0.1 --port=5000 > flask.log 2>&1 &
sleep 5

echo "--- Step 1: Create Ticket ---"
CREATE_RESP=$(curl -s -X POST http://127.0.0.1:5000/api/tickets -H "Content-Type: application/json" -d '{"type":"printing","requester":"QA User","requesterDept":"QA","facility":"Main","priority":"normal","filePath":"\\\\srv\\share\\a.pdf","mailingType":"regular"}')
echo "$CREATE_RESP"
TICKET_ID=$(echo "$CREATE_RESP" | grep -oP '"id":\s*\K\d+')

echo "--- Step 2: Assign Mike Rodriguez ---"
curl -s -X PUT http://127.0.0.1:5000/api/tickets/$TICKET_ID/assign -H "Content-Type: application/json" -H "X-User: Sarah Chen" -d '{"assignTo":"Mike Rodriguez"}'

echo "--- Step 3: Reassign Anna Kowalski ---"
curl -s -X PUT http://127.0.0.1:5000/api/tickets/$TICKET_ID/assign -H "Content-Type: application/json" -H "X-User: Sarah Chen" -d '{"assignTo":"Anna Kowalski"}'

echo "--- Step 4: Cancel Ticket ---"
curl -s -o /dev/null -w "Status Code: %{http_code}\n" -X PUT http://127.0.0.1:5000/api/tickets/$TICKET_ID/status -H "Content-Type: application/json" -H "X-User: Sarah Chen" -d '{"status":"cancelled"}'

echo "--- Step 5: Try Assign (Should Fail 400) ---"
curl -s -o /dev/null -w "Status Code: %{http_code}\n" -X PUT http://127.0.0.1:5000/api/tickets/$TICKET_ID/assign -H "Content-Type: application/json" -H "X-User: Sarah Chen" -d '{"assignTo":"Mike Rodriguez"}'

echo "--- Step 6: Restore to Pending ---"
curl -s -o /dev/null -w "Status Code: %{http_code}\n" -X PUT http://127.0.0.1:5000/api/tickets/$TICKET_ID/status -H "Content-Type: application/json" -d '{"status":"pending"}'
