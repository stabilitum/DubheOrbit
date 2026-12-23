SELECT EXISTS (SELECT FROM data.remote_ftp_methods WHERE id=$1 AND protocol=$2)
