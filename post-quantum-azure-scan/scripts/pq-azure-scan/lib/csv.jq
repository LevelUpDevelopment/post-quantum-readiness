# Turns a JSON array of objects into CSV with a header row.
# Nested values are written as JSON text. Text that Excel could read as a formula gets a leading apostrophe.
def cell:
  if . == null then ""
  elif type == "object" or type == "array" then tojson
  elif type == "string" and test("^[=+@]") then "'" + .
  else .
  end;

if type != "array" or length == 0 then empty
else
  (reduce .[] as $r ([]; . + (($r | keys_unsorted) - .))) as $cols
  | $cols,
    (.[] | . as $r | [ $cols[] | $r[.] | cell ])
  | @csv
end
