INSERT INTO groups (id, guid, type) VALUES
(1, 'b4f5e8d5-3c7e-4d3a-9f6e-3f4e5d6c7b8a', 'app'),
(2, 'e5f6a7b8-c9d0-1e2f-3a4b-5c6d7e8f9a0b', 'app');

INSERT INTO destinations (id, group_id, port, protocol, start_port, end_port) VALUES (1, 2, 80, 'tcp', 80, 80);

INSERT INTO policies (id, group_id, destination_id) VALUES (1, 1, 1);
