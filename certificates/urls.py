from django.urls import path
from .views import issue_certificate, delete_certificate

urlpatterns = [
    path('certificate/', issue_certificate, name='issue_certificate'),
    path('certificate/delete/', delete_certificate, name='delete_certificate'),
]
