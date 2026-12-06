-- Sample books. Only loaded when the books table is empty.

INSERT INTO books(isbn, title, author, category, total_copies, available_copies) VALUES
  ('978-0132350884', 'Clean Code', 'Robert C. Martin', 'Computer Science', 3, 3),
  ('978-0134685991', 'Effective Java', 'Joshua Bloch', 'Computer Science', 2, 2),
  ('978-0062316097', 'Sapiens', 'Yuval Noah Harari', 'History', 4, 4),
  ('978-0143127741', 'The Body Keeps the Score', 'Bessel van der Kolk', 'Psychology', 2, 2),
  ('978-1501139154', 'Educated', 'Tara Westover', 'Biography', 1, 1),
  ('978-0321563842', 'The C Programming Language', 'Brian W. Kernighan', 'Computer Science', 3, 3),
  ('978-0061120084', 'To Kill a Mockingbird', 'Harper Lee', 'Fiction', 5, 5)
