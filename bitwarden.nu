export def "logins-by-most-common-passwords" [
]: any -> table<password: string name: string uris: table username: string> {
  get items
    | default {} login
    | select name login
    | flatten --all login
    | where ('password' in ($it | columns))
    | where ($it.password | is-not-empty)
    | group-by password --to-table
    | reject items.password
    | sort-by --reverse { $in.items | length }
    | update items { select name uris username }
}
