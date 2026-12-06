-- Performance and integrity indexes. Safe to run repeatedly.

CREATE INDEX IF NOT EXISTS idx_queue_waiting_order
    ON queue_entries(status, action, created_at, id);

CREATE INDEX IF NOT EXISTS idx_queue_user_book
    ON queue_entries(user_id, book_id, action, status);

CREATE INDEX IF NOT EXISTS idx_reservations_book_order
    ON reservations(book_id, status, created_at, id);

CREATE INDEX IF NOT EXISTS idx_transactions_user_book_status
    ON transactions(user_id, book_id, status);

CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_dedupe
    ON notifications(user_id, dedupe_key);

CREATE INDEX IF NOT EXISTS idx_notifications_user
    ON notifications(user_id, read_at, id);

CREATE INDEX IF NOT EXISTS idx_login_attempts_lookup
    ON login_attempts(ip, username, attempted_at)
