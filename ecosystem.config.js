module.exports = {
  apps: [{
    name: 'netentsec-autologin',
    script: '/usr/bin/python3',
    args: 'netentsec_autologin.py',
    cwd: '/opt/netentsec',
    instances: 1,
    autorestart: true,
    watch: false,
    max_memory_restart: '100M',
    error_file: '/tmp/netentsec-pm2-error.log',
    out_file: '/tmp/netentsec-pm2-out.log',
    log_date_format: 'YYYY-MM-DD HH:mm:ss',
    merge_logs: true,
    restart_delay: 5000,
    env: {
      NODE_ENV: 'production'
    }
  }]
};
