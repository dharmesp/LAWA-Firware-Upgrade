"""Command-line update (same logic as the in-app button)."""
import updater

c = updater.check()
print(c)
if c.get("update_available"):
    print("Updating...")
    print("Files updated:", len(updater.apply()))
    print("Done. New version:", updater.local_version())
elif not c.get("error"):
    print("Already up to date.")
