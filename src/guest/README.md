# Guest side

`load-guest.sh` puts these scripts in the guest's `~/vmlog`.

| | |
|---|---|
| `sudo ./load-vmlog.sh` | arm VMLog |
| `sudo ./load-vmloge.sh` | arm VMLog-E |
| `sudo ./load-vmexit.sh` | arm VMExit |
| `sudo ./unload.sh` | disarm whichever is armed |
| `./run-sclat.sh [rep N]` | time twelve system calls, N passes |

One recorder is armed at a time.

## Comparing them

```bash
cd ~/vmlog
./run-sclat.sh rep 3                                       # nothing armed
sudo ./load-vmlog.sh  && ./run-sclat.sh rep 3 && sudo ./unload.sh
sudo ./load-vmloge.sh && ./run-sclat.sh rep 3 && sudo ./unload.sh
sudo ./load-vmexit.sh && ./run-sclat.sh rep 3 && sudo ./unload.sh
```

The tables show microseconds per call and are saved in `~/sclat-results/`. Copy
them out before `load-guest.sh stop`:

```bash
scp -i guest-disk/guest_key -P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -r vmlog@127.0.0.1:sclat-results .
```
