# client
```
make ssl_ctx
then define the config
{
  local_params:{
    max_idle_timeout_ms,
    initial_max_data,
    ...
  },
  # handler functions
  on_connected,
  on_data,
  on_close,

  user
}
```