How to run the code 



1\. open cmd 



2\. type "**cd C:\\Users\\bobby\\OneDrive\\Desktop\\secure email application**" and hit enter



3\. type "python app.py"



4\. type "http://127.0.0.1:5000"  in chrome and you will be able to see the secure email page 



\\



1. so this is the frontend code which is been provided which have the uuser sign in module , user registration module , user can send the email to the other user which is registertedd with us and this email channel is secure.. n

he 

2\. I will be also sending the model training code for detecting the spam / legitimate email .. and will integrate on this frontend 





as of nw the model training has been done and in progress to integrate with this web app so that wheever the user receive any email .. it will show whether its spam / legitimate





the code which i will share on the group is the training code which have the below implementation 





1. Collection of the dataset , so have collected the csv file which will have the body of the email received from multiple user and corresponindg labels. lables means (0- legitimate email / 1 - for spam email)

&nbsp;	so the csv have 2 column one for the body of the email and second for the type of the email whether its a spam or legitimate



2\. step is cleaning of the dtaset so sometime in teh datset it can happen that you mig mistakenly add the null values or any special character like \*()\*()\_::>" in the email so we will clean that email too 



3\. use nlp to conver the text to meaningfull fature



4\. divide the dtaset in training and testing 





5\. train the random forest model 





6.save the model and integrate it to our frontend/







This is all u can show to guide for tomorrow..... I will be completing the other part by 2 days









