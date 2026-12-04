logs=["09:00 mahadev 192.168.1.10 LOGIN FAILED",
    "09:03 mahadev 192.168.1.10 LOGIN FAILED",
    "09:05 mahadev 192.168.1.20 LOGIN SUCCESS",
    "09:08 mahadev 192.168.1.20 PRIVILEGE ADMIN",
    "09:10 mahadev 192.168.1.20 FILE payroll.csv DOWNLOAD",
    "09:12 mahadev 192.168.1.20 FILE employee_data.xlsx DOWNLOAD",
    "09:15 mahadev 192.168.1.20 USB payroll.csv COPY 30MB",
    "09:18 mahadev 192.168.1.20 USB employee_data.xlsx COPY 35MB",
    "09:22 mahadev 192.168.1.20 TRANSFER payroll.csv 40MB EXTERNAL",
    "09:25 mahadev 192.168.1.20 TRANSFER employee_data.xlsx 35MB EXTERNAL",
    "09:28 mahadev 192.168.1.30 NETWORK SUCCESS",
    "09:32 mahadev 192.168.1.30 FILE salary.xlsx DOWNLOAD",
    "09:35 mahadev 192.168.1.30 TRANSFER salary.xlsx 30MB EXTERNAL",

    "09:00 john 192.168.1.40 LOGIN SUCCESS",
    "09:05 john 192.168.1.40 FILE report.pdf DOWNLOAD",
    "09:10 john 192.168.1.40 USB report.pdf COPY 15MB",
    "09:15 john 192.168.1.40 TRANSFER report.pdf 15MB EXTERNAL",

    "09:00 alex 192.168.1.50 LOGIN FAILED",
    "09:03 alex 192.168.1.50 LOGIN FAILED",
    "09:06 alex 192.168.1.60 LOGIN SUCCESS",
    "09:08 alex 192.168.1.60 PRIVILEGE ADMIN",
    "09:10 alex 192.168.1.60 FILE customer_data.csv DOWNLOAD",
    "09:15 alex 192.168.1.60 USB customer_data.csv COPY 60MB",
    "09:20 alex 192.168.1.60 TRANSFER customer_data.csv 70MB INTERNAL",

    "09:00 david 192.168.1.70 LOGIN FAILED",
    "09:03 david 192.168.1.70 LOGIN FAILED",
    "09:06 david 192.168.1.80 LOGIN SUCCESS",
    "09:08 david 192.168.1.80 PRIVILEGE ADMIN",
    "09:10 david 192.168.1.80 FILE salary.xlsx DOWNLOAD",
    "09:12 david 192.168.1.80 FILE customer_data.csv DOWNLOAD",
    "09:15 david 192.168.1.80 USB salary.xlsx COPY 35MB",
    "09:18 david 192.168.1.80 USB customer_data.csv COPY 30MB",
    "09:22 david 192.168.1.80 TRANSFER salary.xlsx 40MB EXTERNAL",
    "09:25 david 192.168.1.80 TRANSFER customer_data.csv 35MB EXTERNAL",
    "09:30 david 192.168.1.90 NETWORK SUCCESS",

    "09:00 michael 192.168.1.100 LOGIN FAILED",
    "09:03 michael 192.168.1.100 LOGIN FAILED",
    "09:06 michael 192.168.1.110 LOGIN SUCCESS",
    "09:08 michael 192.168.1.110 PRIVILEGE ADMIN",
    "09:10 michael 192.168.1.110 FILE payroll.csv DOWNLOAD",
    "09:12 michael 192.168.1.110 FILE salary.xlsx DOWNLOAD",
    "09:15 michael 192.168.1.110 USB payroll.csv COPY 30MB",
    "09:18 michael 192.168.1.110 USB salary.xlsx COPY 30MB",
    "09:22 michael 192.168.1.110 TRANSFER payroll.csv 35MB EXTERNAL",
    "09:25 michael 192.168.1.110 TRANSFER salary.xlsx 35MB EXTERNAL",
    "09:30 michael 192.168.1.120 NETWORK SUCCESS",
    "09:35 michael 192.168.1.120 FILE customer_data.csv DOWNLOAD",
    "09:40 michael 192.168.1.120 TRANSFER customer_data.csv 40MB EXTERNAL"]
sensitive_files = ["payroll.csv","employee_data.xlsx","customer_data.csv","salary.xlsx"]
def analyse_activity(logs):
    user_activity={}
    for line in logs:
        time=line.split()[0]
        user=line.split()[1]
        ip=line.split()[2]
        event=line.split()[3]
        status=line.split()[4]
        if user not in user_activity:
            user_activity[user]={"failed_logins":0,"successful_logins":0,"source_ips":set(),"admin_privileges":0,"successful_connections":0,"sensitive_downloads":0,"file_accessed":set(),"usb_copy":0,"usb_data":0,"sensitive_transfers":0,"total_externaltransfers":0,"login_time":[],"download_time":[],"transfer_time":[]}
        user_activity[user]["source_ips"].add(ip)
        if event=="LOGIN":
            if status=="FAILED":
                user_activity[user]["failed_logins"]+=1
            elif status=="SUCCESS":
                user_activity[user]["successful_logins"]+=1
                user_activity[user]["login_time"].append(time)
        elif event=="PRIVILEGE":
            user_level=line.split()[4]
            if user_level=="ADMIN":
                user_activity[user]["admin_privileges"]+=1
        elif event=="NETWORK":
            network_connection=line.split()[4]
            if network_connection=="SUCCESS":
                user_activity[user]["successful_connections"]+=1
        elif event=="FILE":
            file=line.split()[4]
            action=line.split()[5]
            if file in sensitive_files and action=="DOWNLOAD":
                user_activity[user]["file_accessed"].add(file)
                user_activity[user]["download_time"].append(time)
                user_activity[user]["sensitive_downloads"]+=1
        elif event=="USB":
            usb_file=line.split()[4]
            usb_activity=line.split()[5]
            usb_size=line.split()[6]
            total_size=int(usb_size.replace("MB",""))
            if usb_file in sensitive_files and usb_activity=="COPY":
                user_activity[user]["usb_copy"]+=1
                user_activity[user]["usb_data"]+=total_size
        elif event=="TRANSFER":
            transfile=line.split()[4]
            transsize=line.split()[5]
            location=line.split()[6]
            total_transsize=int(transsize.replace("MB",""))
            if transfile in sensitive_files and location=="EXTERNAL":
                user_activity[user]["sensitive_transfers"]+=1
                user_activity[user]["transfer_time"].append(time)
                user_activity[user]["total_externaltransfers"]+=total_transsize
    return user_activity
def multistage_attack(logs):
    result=analyse_activity(logs)
    for user,count in result.items():
        unique_ips=len(count["source_ips"])
        unique_sensitivefiles=len(count["file_accessed"])
        login_timee=count["login_time"]
        for login in login_timee:
            loghr=int(login.split(":")[0])
            logmin=int(login.split(":")[1])
            total_log=loghr*60 + logmin
            download_count=0
            transfer_count=0
            download_timee=count["download_time"]
            for download in download_timee:
                dwnldhr=int(download.split(":")[0])
                dwnldmin=int(download.split(":")[1])
                total_dwnld=dwnldhr*60 + dwnldmin
                dwnld_diff=total_dwnld-total_log
                if 0<=dwnld_diff<=30:
                    download_count+=1
            transfer_timee=count["transfer_time"]
            for transfer in transfer_timee:
                transhr=int(transfer.split(":")[0])
                transmin=int(transfer.split(":")[1])
                total_transfer=transhr*60 + transmin
                trans_diff=total_transfer-total_log
                if 0<=trans_diff<=30:
                    transfer_count+=1
        if count["failed_logins"]>=2 and count["successful_logins"]>=1 and unique_ips>=3 and count["admin_privileges"]>=1 and count["successful_connections"]>=1 and count["sensitive_downloads"]>=3 and unique_sensitivefiles>=3 and count["usb_copy"]>=2 and count["usb_data"]>=60 and count["sensitive_transfers"]>=3 and count["total_externaltransfers"]>=100 and download_count>=2 and transfer_count>=2:
             print("ALERT!!!",user,"-","Enterprise level attack detected")
multistage_attack(logs)