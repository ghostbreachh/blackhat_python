import socket 

target_host = "www.google.com"
target_port = 80 

client = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
#AF_INET indicates we will use an ipv4 
#SOCK_STREAM indicates this will be a tcp client
client.connect((target_host,target_port))
# we are here connecting client with server
client.send(b"GET /HTTP/1.1\r\nHost: google.com\r\n\r\n")
# sent some data to the client 

response = client.recv(4096)
# got the response back from the client
print(response.decode())
# print the response 
client.close()
# closed the connection 

