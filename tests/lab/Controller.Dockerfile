FROM sts/proxmox-deployer:local
COPY --chmod=0555 *.py configure.yml /lab/
COPY --chmod=0555 crescendo/*.py /lab/crescendo/
COPY --chmod=0555 ansible/*.yml /lab/ansible/
WORKDIR /lab
USER 10001:10001
ENTRYPOINT ["python3","-Bu","/lab/controller.py"]
CMD []
