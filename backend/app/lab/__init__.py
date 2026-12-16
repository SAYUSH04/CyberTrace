"""The Docker attack lab (lab/docker-compose.yml): real SSH logs in, real firewall and account changes out.

A case whose log_source is LAB_SOURCE reads the lab server's real /var/log/auth.log
instead of a scenario folder, and an approved action changes the lab server for real.
Everything happens inside the lab containers on an internal Docker network.
"""

LAB_SOURCE = "lab"
